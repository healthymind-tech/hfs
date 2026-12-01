//! Behaviour every [`IdpStore`] must show for the P1 tables (credentials,
//! action tokens, logout outbox, session metadata). Run by the memory
//! store's unit tests and by the PostgreSQL integration tests.

#![doc(hidden)]

use chrono::{Duration, Utc};
use serde_json::json;

use crate::store::*;
use crate::user::{RealmUser, UserAuthz, UserKind};

fn user(id: &str) -> RealmUser {
    RealmUser {
        id: id.into(),
        username: format!("name-{id}"),
        kind: UserKind::Staff,
        display_name: None,
        email: Some(format!("{id}@example.org")),
        email_verified: false,
        links: vec![],
        external_subject: None,
        disabled: false,
        given_name: None,
        family_name: None,
        authz: UserAuthz {
            realm_roles: vec!["viewer".into()],
            client_roles: [("app".to_string(), vec!["admin".to_string()])].into(),
            groups: vec!["staff".into()],
            attributes: [("dept".to_string(), vec!["icu".to_string()])].into(),
        },
    }
}

/// Panics on the first deviation. `realm_id` must exist, with no users
/// named `pc-u1` / `pc-u2`.
pub async fn p1_contract(store: &dyn IdpStore, realm_id: &str) {
    let now = Utc::now();
    store.put_user(realm_id, user("pc-u1")).await.unwrap();
    store.put_user(realm_id, user("pc-u2")).await.unwrap();
    // Roles, groups and attributes round-trip.
    let u = store.get_user(realm_id, "pc-u1").await.unwrap().unwrap();
    assert_eq!(u.authz, user("pc-u1").authz);

    // Credentials.
    let cred = |id: &str, uid: &str, kind: &str, secret: &str| Credential {
        id: id.into(),
        user_id: uid.into(),
        kind: kind.into(),
        secret: secret.into(),
        meta: json!({"name": id}),
        created_at: now,
        last_used_at: None,
    };
    store
        .put_credential(realm_id, cred("c-totp", "pc-u1", "totp", "sealed"))
        .await
        .unwrap();
    for i in 0..3 {
        store
            .put_credential(
                realm_id,
                cred(
                    &format!("c-rc{i}"),
                    "pc-u1",
                    "recovery-code",
                    &format!("d{i}"),
                ),
            )
            .await
            .unwrap();
    }
    assert!(
        store
            .put_credential(realm_id, cred("c-x", "nobody", "totp", "s"))
            .await
            .is_err(),
        "unknown user"
    );
    store
        .put_credential("no-such-realm", cred("c-y", "pc-u1", "totp", "s"))
        .await
        .expect_err("user of another realm");
    let list = store.list_credentials(realm_id, "pc-u1").await.unwrap();
    assert_eq!(list.len(), 4);
    assert!(list.iter().all(|c| c.kind != "password"));
    assert!(
        store
            .list_credentials(realm_id, "pc-u2")
            .await
            .unwrap()
            .is_empty()
    );
    // TOTP step CAS.
    assert!(
        store
            .advance_credential_step(realm_id, "c-totp", 100, now)
            .await
            .unwrap()
    );
    assert!(
        !store
            .advance_credential_step(realm_id, "c-totp", 100, now)
            .await
            .unwrap()
    );
    assert!(
        !store
            .advance_credential_step(realm_id, "c-totp", 99, now)
            .await
            .unwrap()
    );
    assert!(
        store
            .advance_credential_step(realm_id, "c-totp", 101, now)
            .await
            .unwrap()
    );
    assert!(
        !store
            .advance_credential_step("other", "c-totp", 500, now)
            .await
            .unwrap()
    );
    // Recovery code consumed once.
    assert!(
        store
            .consume_credential(realm_id, "pc-u1", "recovery-code", "d1")
            .await
            .unwrap()
    );
    assert!(
        !store
            .consume_credential(realm_id, "pc-u1", "recovery-code", "d1")
            .await
            .unwrap()
    );
    assert!(
        !store
            .consume_credential(realm_id, "pc-u2", "recovery-code", "d0")
            .await
            .unwrap()
    );
    store
        .update_credential_meta(realm_id, "c-totp", json!({"lastStep": 101, "n": 1}), now)
        .await
        .unwrap();
    let t = store
        .list_credentials(realm_id, "pc-u1")
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id == "c-totp")
        .unwrap();
    assert_eq!(t.meta["n"], 1);
    assert!(t.last_used_at.is_some());
    // Password credentials are untouched by delete_credentials.
    store
        .set_password_hash(realm_id, "pc-u1", "$argon2id$x", false)
        .await
        .unwrap();
    assert_eq!(
        store
            .delete_credentials(realm_id, "pc-u1", Some("recovery-code"), None)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .delete_credentials(realm_id, "pc-u1", None, None)
            .await
            .unwrap(),
        1
    );
    assert!(
        store
            .get_password_hash(realm_id, "pc-u1")
            .await
            .unwrap()
            .is_some()
    );

    // Action tokens: rate limit, latest wins, single use, expiry, kind.
    let tok = |h: &str, uid: &str, kind: &str, at: chrono::DateTime<Utc>| ActionToken {
        token_hash: h.into(),
        realm_id: realm_id.into(),
        user_id: uid.into(),
        kind: kind.into(),
        payload: json!({"email": "a@b.org"}),
        created_at: at,
        expires_at: at + Duration::minutes(30),
    };
    assert!(
        store
            .issue_action_token(
                tok("t1", "pc-u1", "reset-password", now - Duration::minutes(5)),
                60
            )
            .await
            .unwrap()
    );
    assert!(
        !store
            .issue_action_token(
                tok(
                    "t2",
                    "pc-u1",
                    "reset-password",
                    now - Duration::minutes(5) + Duration::seconds(30)
                ),
                60
            )
            .await
            .unwrap(),
        "rate limited"
    );
    assert!(
        store
            .issue_action_token(tok("t3", "pc-u1", "reset-password", now), 60)
            .await
            .unwrap()
    );
    assert!(
        store
            .issue_action_token(tok("t4", "pc-u1", "verify-email", now), 60)
            .await
            .unwrap()
    );
    assert!(
        store
            .take_action_token(realm_id, "t1", "reset-password", now)
            .await
            .unwrap()
            .is_none(),
        "superseded"
    );
    assert!(
        store
            .take_action_token(realm_id, "t3", "verify-email", now)
            .await
            .unwrap()
            .is_none(),
        "wrong kind"
    );
    let got = store
        .take_action_token(realm_id, "t3", "reset-password", now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.user_id, "pc-u1");
    assert_eq!(got.payload["email"], "a@b.org");
    assert!(
        store
            .take_action_token(realm_id, "t3", "reset-password", now)
            .await
            .unwrap()
            .is_none(),
        "single use"
    );
    assert!(
        store
            .take_action_token(realm_id, "t4", "verify-email", now + Duration::hours(1))
            .await
            .unwrap()
            .is_none(),
        "expired"
    );

    // Logout outbox.
    let d = |id: &str, at: chrono::DateTime<Utc>| LogoutDelivery {
        id: id.into(),
        realm_id: realm_id.into(),
        client_id: "app".into(),
        uri: "https://rp.example.org/bcl".into(),
        claims: json!({"sid": "s1"}),
        attempts: 0,
        created_at: at,
        next_attempt_at: at,
        last_error: None,
        delivered_at: None,
        status: "pending".into(),
    };
    store
        .enqueue_logout(d("l1", now - Duration::seconds(10)))
        .await
        .unwrap();
    store
        .enqueue_logout(d("l2", now + Duration::seconds(60)))
        .await
        .unwrap();
    let due = store.due_logouts(now, 10).await.unwrap();
    assert_eq!(
        due.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
        ["l1"]
    );
    store
        .finish_logout(
            "l1",
            false,
            Some(now + Duration::seconds(5)),
            Some("503".into()),
            now,
        )
        .await
        .unwrap();
    assert!(store.due_logouts(now, 10).await.unwrap().is_empty());
    let due = store
        .due_logouts(now + Duration::seconds(120), 10)
        .await
        .unwrap();
    assert_eq!(due.len(), 2);
    assert_eq!(due.iter().find(|x| x.id == "l1").unwrap().attempts, 1);
    store
        .finish_logout("l1", true, None, None, now)
        .await
        .unwrap();
    store
        .finish_logout("l2", false, None, Some("gave up".into()), now)
        .await
        .unwrap();
    assert!(
        store
            .due_logouts(now + Duration::days(1), 10)
            .await
            .unwrap()
            .is_empty()
    );
    let all = store.list_logouts(realm_id, 10).await.unwrap();
    let st = |id: &str| all.iter().find(|x| x.id == id).unwrap().status.clone();
    assert_eq!(st("l1"), "delivered");
    assert_eq!(st("l2"), "failed");

    // Session metadata and grants by session.
    let s = SsoSession {
        id_hash: "pc-sess".into(),
        realm_id: realm_id.into(),
        user_id: "pc-u2".into(),
        sid: "pc-sid".into(),
        auth_time: now,
        amr: vec!["pwd".into()],
        acr: Some("1".into()),
        created_at: now,
        last_seen_at: now,
        expires_at: now + Duration::hours(1),
        revoked_at: None,
        ip: Some("198.51.100.4".into()),
        user_agent: Some("Mozilla/5.0".into()),
    };
    store.put_session(s.clone()).await.unwrap();
    let mut up = s.clone();
    up.amr = vec!["pwd".into(), "otp".into(), "mfa".into()];
    up.acr = Some("2".into());
    store.put_session(up.clone()).await.unwrap();
    let back = store
        .get_session(realm_id, "pc-sess")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.ip.as_deref(), Some("198.51.100.4"));
    assert_eq!(back.user_agent.as_deref(), Some("Mozilla/5.0"));
    assert_eq!(
        back.acr.as_deref(),
        Some("2"),
        "step-up updates the session"
    );
    for (gid, sess) in [("pc-g1", Some("pc-sess")), ("pc-g2", None)] {
        store
            .put_grant(GrantRecord {
                id: gid.into(),
                realm_id: realm_id.into(),
                client_id: "app".into(),
                subject: "pc-u2".into(),
                scopes: vec!["openid".into()],
                audience: vec![],
                context: Default::default(),
                fhir_user: None,
                sso_session_id: sess.map(String::from),
                auth_time: Some(now),
                created_at: now,
                expires_at: now + Duration::hours(1),
                revoked_at: None,
                revoked_reason: None,
            })
            .await
            .unwrap();
    }
    let g = store
        .list_grants(
            realm_id,
            &GrantFilter {
                sso_session_id: Some("pc-sess".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        g.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
        ["pc-g1"]
    );

    // Deleting a user removes its credentials and tokens.
    store
        .put_credential(realm_id, cred("c-z", "pc-u2", "totp", "s"))
        .await
        .unwrap();
    assert!(
        store
            .issue_action_token(tok("t9", "pc-u2", "reset-password", now), 60)
            .await
            .unwrap()
    );
    assert!(store.delete_user(realm_id, "pc-u2").await.unwrap());
    assert!(
        store
            .take_action_token(realm_id, "t9", "reset-password", now)
            .await
            .unwrap()
            .is_none()
    );
    // Purge removes expired tokens.
    assert!(
        store
            .issue_action_token(
                tok("t10", "pc-u1", "verify-email", now - Duration::hours(2)),
                60
            )
            .await
            .unwrap()
    );
    store.purge_expired(now).await.unwrap();
    assert!(
        store
            .take_action_token(realm_id, "t10", "verify-email", now - Duration::hours(2))
            .await
            .unwrap()
            .is_none()
    );
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn memory_store_follows_the_p1_contract() {
        use crate::realm::{RealmName, RealmSpec};
        use crate::store::{IdpStore, RealmRecord};
        let s = crate::memory::MemoryStore::new();
        s.put_realm(
            RealmRecord {
                id: "r1".into(),
                spec: RealmSpec::new(RealmName::parse("r").unwrap(), "R"),
                revision: 0,
            },
            None,
        )
        .await
        .unwrap();
        super::p1_contract(&s, "r1").await;
    }
}
