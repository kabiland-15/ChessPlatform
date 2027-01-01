//! What the server does before a handler runs and after it is done: limits, the host check, and the headers on every answer.

mod common;

use std::net::SocketAddr;

use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::Method;
use chess_server::config::AuthMode;
use chess_server::{AppState, Config, router};
use common::{Api, ScriptedEngine, config, id_of};
use futures_util::SinkExt;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

/// The server as `main` starts it, with every connection coming from this machine (where nginx is).
fn behind_nginx(config: &Config) -> Api {
    let app: Router = router(AppState::new(config, ScriptedEngine::new()), config);
    let peer = SocketAddr::from(([127, 0, 0, 1], 50_000));
    Api::from_router(app.layer(axum::Extension(ConnectInfo(peer))))
}

fn public() -> Config {
    let mut c = config();
    c.public_facing = true;
    c.auth = Some(AuthMode::Dev);
    c.iam.issuer = Some("https://login.example.com".into());
    c
}

const HEALTH: &str = "/api/v1/health";
const ME: &str = "/api/v1/me";

#[tokio::test]
async fn the_board_may_run_its_own_scripts_and_reach_the_iam_service_only() {
    let api = behind_nginx(&public());
    let page = api.get("/").await;
    let policy = page.header("content-security-policy");
    let hash = bulwark::inline_script_hashes(&page.body);
    assert!(
        hash.starts_with("'sha256-"),
        "the page has an inline script"
    );
    assert!(
        policy.contains(&format!("script-src 'self' {hash};")),
        "{policy}"
    );
    assert!(
        policy.contains("connect-src 'self' https://login.example.com;"),
        "{policy}"
    );
    assert!(!policy.contains("unsafe"), "{policy}");
    // what the policy forbids must not be in the page
    assert!(!page.body.contains("style=\""));
    assert!(!page.body.contains("<style"));
    assert_eq!(page.header("x-frame-options"), "DENY");
    assert!(page.headers.contains_key("strict-transport-security"));

    let docs = api.get("/api-docs").await;
    let policy = docs.header("content-security-policy");
    assert!(policy.contains(&bulwark::inline_script_hashes(&docs.body)));

    for path in [HEALTH, "/api/v1/nowhere", "/app.js"] {
        assert_eq!(
            api.get(path).await.header("x-content-type-options"),
            "nosniff",
            "{path}"
        );
    }
}

#[tokio::test]
async fn one_address_is_limited_and_cannot_pretend_to_be_another() {
    let api = behind_nginx(&public());
    let ask = async |forwarded: &str, path: &str| {
        api.send_with(Method::GET, path, None, &[("x-forwarded-for", forwarded)])
            .await
    };
    let mut refused = None;
    for i in 0..200 {
        let reply = ask(&format!("10.9.8.{i}, 203.0.113.9"), ME).await;
        if reply.status == 429 {
            refused = Some(reply);
            break;
        }
    }
    let refused = refused.expect("the limit is reached whatever the caller claims");
    assert_eq!(refused.header("retry-after"), "1");
    assert_eq!(refused.json["status"], 429);
    assert!(refused.json["reasons"].is_array(), "the usual error body");
    assert_eq!(ask("203.0.113.10", ME).await.status, 200);
    assert_eq!(ask("203.0.113.9", HEALTH).await.status, 200);
}

#[tokio::test]
async fn engine_work_is_limited_for_each_person() {
    let api = behind_nginx(&public());
    let game = api
        .post_as("dev-alice", "/api/v1/games", r#"{"mode":"SANDBOX"}"#)
        .await
        .expect(201);
    let path = format!("/api/v1/games/{}/engine-move", id_of(&game));
    let mut statuses = Vec::new();
    for _ in 0..60 {
        statuses.push(api.post_as("dev-alice", &path, "").await.status.as_u16());
    }
    assert!(!statuses[..30].contains(&429), "{statuses:?}");
    assert!(statuses.contains(&429), "{statuses:?}");
    // the same address, another person; and alice may still look at her games
    assert_ne!(api.post_as("dev-bob", &path, "").await.status, 429);
    let game = format!("/api/v1/games/{}", id_of(&game));
    assert_eq!(api.get_as("dev-alice", &game).await.status, 200);
}

#[tokio::test]
async fn limits_can_be_switched_off() {
    let mut c = public();
    c.rate_limits = false;
    let api = behind_nginx(&c);
    for _ in 0..200 {
        assert_eq!(api.get(ME).await.status, 200);
    }
}

#[tokio::test]
async fn a_private_server_does_not_answer_to_the_name_of_a_web_page() {
    let private = behind_nginx(&config());
    let ask = async |api: &Api, host: &str| {
        let origin = format!("http://{host}");
        api.send_with(
            Method::POST,
            "/api/v1/games",
            Some(r#"{"mode":"SANDBOX"}"#),
            &[("host", host), ("origin", &origin)],
        )
        .await
        .status
    };
    assert_eq!(ask(&private, "evil.example:8080").await, 421);
    assert_eq!(ask(&private, "localhost:8080").await, 201);
    assert_eq!(ask(&private, "127.0.0.1:8080").await, 201);
    // a public one has a name this setting does not know
    let mut open = public();
    open.auth = None;
    assert_eq!(ask(&behind_nginx(&open), "chess.example.com").await, 201);
}

#[tokio::test]
async fn a_body_over_the_limit_is_413() {
    let api = behind_nginx(&config());
    let huge = format!(r#"{{"mode":"{}"}}"#, "x".repeat(1024 * 1024));
    let reply = api.post("/api/v1/games", &huge).await;
    assert_eq!(reply.status, 413);
    assert_eq!(reply.json["status"], 413);
}

#[tokio::test]
async fn one_person_can_hold_only_so_many_websockets_and_not_flood_one() {
    let mut c = config();
    c.auth = Some(AuthMode::Dev);
    let app = router(AppState::new(&c, ScriptedEngine::new()), &c);
    let api = Api::from_router(app.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    let id = id_of(
        &api.post_as("dev-alice", "/api/v1/matches", "{}")
            .await
            .expect(201),
    );
    let open = async || {
        let ticket = api
            .post_as("dev-alice", &format!("/api/v1/matches/{id}/ticket"), "")
            .await
            .expect(200);
        let ticket = ticket["ticket"].as_str().unwrap().to_string();
        connect_async(format!(
            "ws://{address}/api/v1/matches/{id}/live?ticket={ticket}"
        ))
        .await
    };
    // a script that will not stop talking is cut off: soon there is nobody to send to
    let mut chatty = open().await.expect("the first").0;
    let flood = async {
        while chatty.send(Message::text("{}")).await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), flood)
        .await
        .expect("the server hangs up");

    let mut held = Vec::new();
    for _ in 0..10 {
        held.push(open().await.expect("within the limit").0);
    }
    let refused = open().await.expect_err("one too many").to_string();
    assert!(refused.contains("429"), "{refused}");
    // closing one makes room
    drop(held.pop());
    for attempt in 0.. {
        if open().await.is_ok() {
            break;
        }
        assert!(attempt < 50, "the place was never given back");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_parameter_or_key_nobody_listed_never_reaches_a_handler() {
    let api = behind_nginx(&config());
    let id = id_of(&api.create_play("WHITE", 5).await);
    let game = format!("/api/v1/games/{id}");
    for (path, reason) in [
        (format!("{game}?debug=1"), "debug: is not known here"),
        ("/api/v1/games/a%20b".into(), "id: must be"),
        ("/api/v1/puzzles?limit=9999".into(), "limit: must be"),
        ("/api/v1/puzzles?limit=1&limit=2".into(), "only once"),
        ("/api/v1/me?x=1".into(), "x: is not known here"),
        ("/api/v1/health?x=1".into(), "x: is not known here"),
    ] {
        let body = api.get(&path).await.expect(400);
        assert!(body.to_string().contains(reason), "{path}: {body}");
    }
    for (path, sent, reason) in [
        (
            "moves",
            r#"{"uci":"e2e4","admin":true}"#,
            "admin: is not known",
        ),
        ("moves", r#"{"uci":"e2e4; quit"}"#, "uci: must be"),
        (
            "moves",
            r#"{"uci":"e2e4","skillLevel":21}"#,
            "skillLevel: must be",
        ),
        (
            "setup",
            r#"{"pieces":[{"square":"j9"}]}"#,
            "pieces[0].square: must be",
        ),
        ("undo", r#"{"times":5}"#, "nothing is expected"),
    ] {
        let body = api.post(&format!("{game}/{path}"), sent).await.expect(400);
        assert!(body.to_string().contains(reason), "{path}: {body}");
    }
    // the position the engine is given cannot carry a second command
    let sent = r#"{"mode":"SANDBOX","fen":"8/8/8/8/8/8/8/8 w - - 0 1\ngo infinite"}"#;
    api.post("/api/v1/games", sent).await.expect(400);
}
