//! Every parameter the API takes, route by route, and what each may look like (see `bulwark::Inputs`). What is not here is
//! refused before a handler runs, and a route that is not here takes nothing. What a value means in this game (is the move
//! legal, is the position possible) is still for the handler.

use axum::http::Method;
use axum::response::IntoResponse;
use bulwark::{Accepts, Field, Inputs, Object, Rejected};

use crate::error::{ApiError, MAX_BODY_BYTES};
use crate::settings::{FIELDS, Group, Kind};

/// A move in UCI: e2e4, or e7e8q for a promotion.
fn uci() -> Field {
    Field::text(
        "a move such as e2e4, or e7e8q for a promotion",
        "[a-h][1-8][a-h][1-8][qrbn]?",
        5,
    )
}

fn square() -> Field {
    Field::text("a square from a1 to h8", "[a-h][1-8]", 2)
}

fn color() -> Field {
    Field::one_of(&["WHITE", "BLACK"])
}

fn skill() -> Field {
    Field::integer(0..=20)
}

fn opponent() -> Field {
    Field::text(
        "HUMAN, BOT_EASY, BOT_MID, BOT_HARD or BOT",
        "(?i)HUMAN|BOT_EASY|BOT_MID|BOT_HARD|BOT",
        8,
    )
}

/// A key such as MISSED_FORK, in either case.
fn key() -> Field {
    Field::text("letters, digits and '_'", "[A-Za-z0-9_]+", 64)
}

/// The text of a PGN file: anything but control characters other than tabs and line breaks.
fn pgn() -> Field {
    Field::text(
        "the text of a PGN file",
        r"(?:[^\p{Cc}]|[\t\r\n])*",
        MAX_BODY_BYTES,
    )
}

fn setup() -> Object {
    let piece = Object::new()
        .key("square", square())
        .key("color", color())
        .key(
            "type",
            Field::text("one of k, q, r, b, n, p", "(?i)[kqrbnp]", 1),
        );
    let castling = [
        "whiteKingSide",
        "whiteQueenSide",
        "blackKingSide",
        "blackQueenSide",
    ]
    .into_iter()
    .fold(Object::new(), |o, side| o.key(side, Field::boolean()));
    Object::new()
        .key("pieces", Field::list(Field::object(piece), 64))
        .key("sideToMove", color())
        .key("castling", Field::object(castling))
        .key("enPassant", square())
}

/// Made from the settings themselves, so a new one is allowed here at once.
fn settings() -> Object {
    Group::ALL.iter().fold(Object::new(), |all, group| {
        let fields = FIELDS.iter().filter(|f| f.group == *group);
        let object = fields.fold(Object::new(), |o, f| {
            let field = match f.kind {
                Kind::Flag => Field::boolean(),
                Kind::Choice(list) => {
                    Field::one_of(&list.iter().map(|c| c.code).collect::<Vec<_>>())
                }
            };
            o.key(f.name, field)
        });
        all.key(group.key(), Field::object(object))
    })
}

/// What a player may send over the WebSocket of a match.
pub fn live_message() -> Object {
    Object::new()
        .key(
            "type",
            Field::one_of(&[
                "move",
                "resign",
                "offerDraw",
                "acceptDraw",
                "declineDraw",
                "abort",
                "claimAbandon",
            ]),
        )
        .key("uci", uci())
        .key("ply", Field::integer(0..=100_000))
}

pub fn list() -> Inputs {
    const GET: Method = Method::GET;
    const POST: Method = Method::POST;
    let id = || Accepts::new().path("id", Field::id());
    let mut list = Inputs::new()
        .body_limit(MAX_BODY_BYTES)
        .answer(|rejected, _| {
            match rejected {
                Rejected::Malformed(detail) => ApiError::Unreadable(detail.clone()),
                Rejected::NotAllowed(reasons) => ApiError::Validation(reasons.clone()),
            }
            .into_response()
        })
        .route(
            POST,
            "/api/v1/games",
            Accepts::new().json(
                Object::new()
                    .key("mode", Field::one_of(&["PLAY", "SANDBOX"]))
                    .key("humanColor", color())
                    .key("skillLevel", skill())
                    .key(
                        "fen",
                        Field::text("a position in FEN", r"[A-Za-z0-9/ \-]*", 120),
                    ),
            ),
        )
        .route(
            POST,
            "/api/v1/games/{id}/moves",
            id().json(Object::new().key("uci", uci()).key("skillLevel", skill())),
        )
        .route(POST, "/api/v1/games/{id}/setup", id().json(setup()))
        .route(
            POST,
            "/api/v1/games/{id}/analysis",
            id().json(
                Object::new()
                    .key("depth", Field::integer(1..=25))
                    .key("multipv", Field::integer(1..=3)),
            ),
        )
        .route(
            POST,
            "/api/v1/matches",
            Accepts::new().json(
                Object::new()
                    .key("color", Field::one_of(&["WHITE", "BLACK", "RANDOM"]))
                    .key(
                        "timeControl",
                        // The limits in force are settings; the handler checks and names them.
                        Field::object(
                            Object::new()
                                .key("initialSeconds", Field::integer(-1_000_000..=1_000_000))
                                .key("incrementSeconds", Field::integer(-1_000_000..=1_000_000)),
                        ),
                    ),
            ),
        )
        .route(
            GET,
            "/api/v1/matches/{id}/live",
            id().query("ticket", Field::text("a ticket", "[A-Za-z0-9_-]+", 128)),
        )
        .route(
            GET,
            "/api/v1/puzzles",
            Accepts::new()
                .query("status", Field::one_of(&["NEW", "SOLVED", "GAVE_UP"]))
                .query("limit", Field::integer(1..=200)),
        )
        .route(
            POST,
            "/api/v1/puzzles/{id}/attempt",
            id().json(Object::new().key("uci", uci())),
        )
        .route(
            Method::PUT,
            "/api/v1/settings",
            Accepts::new().json(settings()),
        )
        .route(
            GET,
            "/api/v1/coach/style",
            Accepts::new().query("opponent", opponent()),
        )
        .route(
            GET,
            "/api/v1/coach/plan",
            Accepts::new().query(
                "week",
                Field::text("a Monday as YYYY-MM-DD", "[0-9]{4}-[0-9]{2}-[0-9]{2}", 10),
            ),
        )
        .route(
            POST,
            "/api/v1/coach/imports",
            Accepts::new().json(
                Object::new()
                    .key("pgn", pgn())
                    .key(
                        "asName",
                        Field::text("a name without control characters", r"[^\p{C}]*", 100),
                    )
                    .key(
                        "asColor",
                        Field::text("`white` or `black`", "(?i)white|black", 5),
                    ),
            ),
        )
        .route(
            GET,
            "/api/v1/coach/weaknesses",
            Accepts::new()
                .query("state", key())
                .query("opponent", opponent()),
        )
        .route(
            GET,
            "/api/v1/coach/weaknesses/{category}",
            Accepts::new()
                .path("category", key())
                .query("opponent", opponent()),
        )
        .route(Method::DELETE, "/api/v1/coach/imports/{id}", id());
    // Routes that take the id and nothing else.
    for route in [
        "/api/v1/games/{id}",
        "/api/v1/matches/{id}",
        "/api/v1/puzzles/{id}",
    ] {
        list = list.route(GET, route, id());
    }
    for route in [
        "/api/v1/games/{id}/engine-move",
        "/api/v1/games/{id}/resign",
        "/api/v1/games/{id}/undo",
        "/api/v1/matches/{id}/join",
        "/api/v1/matches/{id}/ticket",
        "/api/v1/matches/{id}/review",
        "/api/v1/puzzles/{id}/give-up",
        "/api/v1/coach/plan/items/{id}/done",
        "/api/v1/coach/plan/items/{id}/skip",
    ] {
        list = list.route(POST, route, id());
    }
    for route in [
        "/api/v1/coach/games/{kind}/{id}",
        "/api/v1/coach/games/{kind}/{id}/findings",
        "/api/v1/coach/games/{kind}/{id}/lesson",
    ] {
        list = list.route(GET, route, id().path("kind", key()));
    }
    list
}
