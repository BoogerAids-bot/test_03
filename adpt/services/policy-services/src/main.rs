use axum::{
    extract::State,
    http::StatusCode,
    response::Json,
    routing::{get, post},
    Router,
};
use chrono::Utc;
use dotenvy::dotenv;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::{env, net::SocketAddr};
use tower_http::cors::CorsLayer;
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    db: PgPool,
}

#[derive(Debug, Deserialize)]
struct EventInput {
    app_name: String,
    action: String,
    domain: String,
    port: i32,
    request_count: i32,
    failed_logins: i32,
    is_known_bad_ip: bool,
    untrusted_file: bool,
    privilege_request: bool,
    child_process_spawn: bool,
    sensitive_file_access: bool,
}

#[derive(Debug, Serialize)]
struct DecisionOutput {
    decision: String,
    total_score: i32,
    explanation: String,
}

#[derive(Debug)]
struct Policy {
    rule_type: String,
    rule_value: String,
    enabled: bool,
}

#[tokio::main]
async fn main() {
    dotenv().ok();

    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL missing");
    let db = PgPool::connect(&database_url)
        .await
        .expect("Failed to connect to database");

    let state = AppState { db };

    let app = Router::new()
        .route("/", get(health))
        .route("/evaluate", post(evaluate_event))
        .route("/events", get(list_events))
        .with_state(state)
        .layer(CorsLayer::permissive());

    let addr = SocketAddr::from(([127, 0, 0, 1], 8081));
    println!("policy-service running on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn health() -> &'static str {
    "policy-service ok"
}

async fn evaluate_event(
    State(state): State<AppState>,
    Json(input): Json<EventInput>,
) -> Result<Json<DecisionOutput>, (StatusCode, String)> {
    let policies = load_policies(&state.db).await.map_err(internal_error)?;

    let (score, reasons) = score_event(&input, &policies);
    let decision = make_decision(score);
    let explanation = build_explanation(&input, &decision, &reasons, score);

    let event_id = Uuid::new_v4();

    sqlx::query(
        r#"
        INSERT INTO events (
            id, app_name, action, domain, port, request_count, failed_logins,
            is_known_bad_ip, untrusted_file, privilege_request,
            child_process_spawn, sensitive_file_access,
            decision, total_score, explanation, created_at
        )
        VALUES (
            $1,$2,$3,$4,$5,$6,$7,
            $8,$9,$10,
            $11,$12,
            $13,$14,$15,$16
        )
        "#,
    )
    .bind(event_id)
    .bind(&input.app_name)
    .bind(&input.action)
    .bind(&input.domain)
    .bind(input.port)
    .bind(input.request_count)
    .bind(input.failed_logins)
    .bind(input.is_known_bad_ip)
    .bind(input.untrusted_file)
    .bind(input.privilege_request)
    .bind(input.child_process_spawn)
    .bind(input.sensitive_file_access)
    .bind(&decision)
    .bind(score)
    .bind(&explanation)
    .bind(Utc::now().naive_utc())
    .execute(&state.db)
    .await
    .map_err(internal_error)?;

    Ok(Json(DecisionOutput {
        decision,
        total_score: score,
        explanation,
    }))
}

async fn list_events(
    State(state): State<AppState>,
) -> Result<Json<Vec<serde_json::Value>>, (StatusCode, String)> {
    let rows = sqlx::query(
        r#"
        SELECT id, app_name, action, domain, decision, total_score, explanation, created_at
        FROM events
        ORDER BY created_at DESC
        LIMIT 50
        "#,
    )
    .fetch_all(&state.db)
    .await
    .map_err(internal_error)?;

    let events = rows
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "id": row.get::<Uuid, _>("id"),
                "app_name": row.get::<String, _>("app_name"),
                "action": row.get::<String, _>("action"),
                "domain": row.get::<String, _>("domain"),
                "decision": row.get::<String, _>("decision"),
                "total_score": row.get::<i32, _>("total_score"),
                "explanation": row.get::<String, _>("explanation"),
                "created_at": row.get::<chrono::NaiveDateTime, _>("created_at"),
            })
        })
        .collect();

    Ok(Json(events))
}

async fn load_policies(db: &PgPool) -> Result<Vec<Policy>, sqlx::Error> {
    let rows = sqlx::query(
        r#"
        SELECT rule_type, rule_value, enabled
        FROM policies
        WHERE enabled = TRUE
        "#,
    )
    .fetch_all(db)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| Policy {
            rule_type: row.get("rule_type"),
            rule_value: row.get("rule_value"),
            enabled: row.get("enabled"),
        })
        .collect())
}

fn score_event(input: &EventInput, policies: &[Policy]) -> (i32, Vec<String>) {
    let mut score = 0;
    let mut reasons = Vec::new();

    if input.is_known_bad_ip {
        score += 80;
        reasons.push("Known bad IP reputation match".to_string());
    }

    if input.failed_logins >= 5 {
        score += 30;
        reasons.push("Too many failed login attempts".to_string());
    }

    if input.request_count > 100 {
        score += 25;
        reasons.push("Abnormally high request count".to_string());
    }

    if input.untrusted_file {
        score += 25;
        reasons.push("Untrusted file involved".to_string());
    }

    if input.privilege_request {
        score += 35;
        reasons.push("Privilege escalation attempt".to_string());
    }

    if input.child_process_spawn {
        score += 30;
        reasons.push("Unexpected child process spawn".to_string());
    }

    if input.sensitive_file_access {
        score += 35;
        reasons.push("Sensitive file access detected".to_string());
    }

    for policy in policies {
        match policy.rule_type.as_str() {
            "block_domain" if input.domain == policy.rule_value => {
                score += 90;
                reasons.push(format!("Blocked domain policy matched: {}", input.domain));
            }
            "block_port" if input.port.to_string() == policy.rule_value => {
                score += 70;
                reasons.push(format!("Blocked port policy matched: {}", input.port));
            }
            "restricted_action" if input.action == policy.rule_value => {
                score += 30;
                reasons.push(format!("Restricted action policy matched: {}", input.action));
            }
            _ => {}
        }
    }

    (score, reasons)
}

fn make_decision(score: i32) -> String {
    if score >= 120 {
        "BLOCK".to_string()
    } else if score >= 70 {
        "VERIFY".to_string()
    } else if score >= 35 {
        "WARN".to_string()
    } else {
        "ALLOW".to_string()
    }
}

fn build_explanation(input: &EventInput, decision: &str, reasons: &[String], score: i32) -> String {
    let mut parts = vec![
        format!("Application: {}", input.app_name),
        format!("Action: {}", input.action),
        format!("Domain: {}", input.domain),
        format!("Risk Score: {}", score),
        format!("Decision: {}", decision),
    ];

    if !reasons.is_empty() {
        parts.push("Reasons:".to_string());
        for reason in reasons {
            parts.push(format!("- {}", reason));
        }
    }

    match decision {
        "BLOCK" => parts.push("Action blocked due to high risk.".to_string()),
        "VERIFY" => parts.push("Verification required for temporary restricted access.".to_string()),
        "WARN" => parts.push("Action allowed with warning and monitoring.".to_string()),
        _ => parts.push("Activity appears acceptable.".to_string()),
    }

    parts.join("\n")
}

fn internal_error(err: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
}