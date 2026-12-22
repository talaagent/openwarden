//! `ow` end to end against a mock server: login, status, list, get, an
//! unchanged sync, lock, unlock, logout, and what never reaches the disk.
//! All data is synthetic (the library's known-answer fixtures).

// `#[tokio::test]` expands to `block_on`, which is fine in tests.
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::too_many_lines
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use openwarden::{EncString, SymmetricKey};
use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PLAIN_ID: &str = "11111111-1111-4111-8111-111111111111";
const ORG_ID: &str = "33333333-3333-4333-8333-333333333333";
const DELETED_ID: &str = "44444444-4444-4444-8444-444444444444";
const FOLDER: &str = "66666666-6666-4666-8666-666666666666";
const USER_ID: &str = "77777777-7777-4777-8777-777777777777";
const REV: &str = "2026-01-02T03:04:05.000Z";
const REVISION_MS: i64 = 1_767_225_600_000;
const ACCESS: &str = "access-token-not-real";
const REFRESH: &str = "refresh-token-not-real";

fn kat() -> Value {
    serde_json::from_str(include_str!("../../openwarden/tests/fixtures/kat.json")).unwrap()
}

fn kat_str<'a>(kat: &'a Value, key: &str) -> &'a str {
    kat[key].as_str().unwrap()
}

/// `(plaintext, encstring)` of a fixture string.
fn string<'a>(kat: &'a Value, name: &str) -> (&'a str, &'a str) {
    let pair = &kat["strings"][name];
    (pair[0].as_str().unwrap(), pair[1].as_str().unwrap())
}

fn sync_json(kat: &Value) -> Value {
    json!({
        "object": "sync",
        "profile": { "id": USER_ID, "email": kat_str(kat, "email"), "key": kat_str(kat, "protected_key_argon2id") },
        "folders": [{ "id": FOLDER, "name": string(kat, "folder_name").1, "revisionDate": REV }],
        "ciphers": [
            {
                "id": PLAIN_ID, "organizationId": null, "folderId": FOLDER, "type": 1,
                "name": string(kat, "name").1, "notes": null, "favorite": true, "reprompt": 0,
                "login": {
                    "username": string(kat, "username").1,
                    "password": string(kat, "password").1,
                    "totp": string(kat, "totp").1,
                    "uris": [{ "uri": string(kat, "uri").1, "match": null }],
                },
                "revisionDate": REV, "deletedDate": null,
            },
            {
                "id": ORG_ID, "organizationId": "88888888-8888-4888-8888-888888888888", "type": 1,
                "name": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "login": { "uris": [] }, "revisionDate": REV,
            },
            {
                "id": DELETED_ID, "organizationId": null, "type": 1,
                "name": string(kat, "name").1,
                "login": { "uris": [] },
                "revisionDate": REV, "deletedDate": REV,
            },
        ],
    })
}

/// A mock server with the account, and `sync_calls` expected `/api/sync`
/// calls.
async fn server(kat: &Value, sync_calls: u64) -> MockServer {
    server_with(kat, sync_calls, sync_json(kat)).await
}

/// [`server`], with its own sync response.
async fn server_with(kat: &Value, sync_calls: u64, sync: Value) -> MockServer {
    let server = MockServer::start().await;
    // Argon2id: the fixture's PBKDF2 count is below the default policy.
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 1, "kdfIterations": 3, "kdfMemory": 16, "kdfParallelism": 4,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=password"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3600,
            "token_type": "Bearer", "Key": kat_str(kat, "protected_key_argon2id"),
            "Kdf": 1, "KdfIterations": 3, "KdfMemory": 16, "KdfParallelism": 4,
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/accounts/revision-date"))
        .and(header("Authorization", format!("Bearer {ACCESS}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(REVISION_MS)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("Authorization", format!("Bearer {ACCESS}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(sync))
        .expect(sync_calls)
        .mount(&server)
        .await;
    server
}

/// A fresh state directory.
fn app_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ow-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `ow` with a clean environment: the state directory, and the CA store
/// settings rustls' platform verifier needs (the nix build sandbox has no
/// system store).
fn ow_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ow"));
    cmd.env_clear().env("OPENWARDEN_APPDATA_DIR", dir);
    for var in ["SSL_CERT_FILE", "SSL_CERT_DIR", "NIX_SSL_CERT_FILE"] {
        if let Some(value) = std::env::var_os(var) {
            cmd.env(var, value);
        }
    }
    cmd
}

fn ow(dir: &Path, session: Option<&str>, args: &[&str]) -> Output {
    let mut cmd = ow_cmd(dir);
    cmd.args(args)
        .env("OW_TEST_PASSWORD", kat_str(&kat(), "password"))
        .stdin(std::process::Stdio::null());
    if let Some(key) = session {
        cmd.env("BW_SESSION", key);
    }
    cmd.output().unwrap()
}

fn ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "status {:?}, stderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn json_out(out: &Output) -> Value {
    serde_json::from_str(&ok(out)).unwrap()
}

/// Every file in the state directory, as bytes.
fn state_bytes(dir: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            all.extend(std::fs::read(path).unwrap());
        }
    }
    all
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// `config server` and `login`; returns the session key.
fn login(dir: &Path, server: &MockServer) -> String {
    ok(&ow(dir, None, &["config", "server", &server.uri()]));
    let kat = kat();
    let key = ok(&ow(
        dir,
        None,
        &[
            "login",
            kat_str(&kat, "email"),
            "--passwordenv",
            "OW_TEST_PASSWORD",
            "--raw",
        ],
    ));
    assert_ne!(key, "");
    key
}

#[tokio::test(flavor = "multi_thread")]
async fn login_read_sync_lock_unlock_logout() {
    let kat = kat();
    // Login syncs once; the later `sync` finds the revision unchanged.
    let server = server(&kat, 1).await;
    let dir = app_dir("flow");
    let key = login(&dir, &server);
    let session = Some(key.as_str());

    let status = json_out(&ow(&dir, session, &["status"]));
    assert_eq!(status["status"], "unlocked");
    assert_eq!(status["userEmail"], kat_str(&kat, "email"));
    assert_eq!(status["userId"], USER_ID);
    assert_eq!(status["serverUrl"], server.uri());

    // The org item has no profile key and reports a decryption failure; deleted items stay out.
    let out = ow(&dir, session, &["list", "items"]);
    let items = json_out(&out);
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert_eq!(items[0]["id"], PLAIN_ID);
    assert_eq!(items[0]["name"], string(&kat, "name").0);
    assert_eq!(items[0]["folderId"], FOLDER);
    assert_eq!(items[0]["login"]["username"], string(&kat, "username").0);
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains(&format!("item {ORG_ID} could not be decrypted"))
    );

    let searched = json_out(&ow(
        &dir,
        session,
        &["list", "items", "--search", "nothing-like-it"],
    ));
    assert_eq!(searched.as_array().unwrap().len(), 0);

    let folders = json_out(&ow(&dir, session, &["list", "folders"]));
    assert_eq!(folders[0]["name"], string(&kat, "folder_name").0);
    assert_eq!(folders[1]["id"], Value::Null);

    assert_eq!(
        ok(&ow(&dir, session, &["get", "password", PLAIN_ID])),
        string(&kat, "password").0
    );
    assert_eq!(
        ok(&ow(
            &dir,
            session,
            &["get", "username", string(&kat, "name").0]
        )),
        string(&kat, "username").0
    );
    let totp = ok(&ow(&dir, session, &["get", "totp", PLAIN_ID]));
    assert_eq!(totp.len(), 6);
    assert!(totp.bytes().all(|byte| byte.is_ascii_digit()));
    let item = json_out(&ow(&dir, session, &["get", "item", PLAIN_ID]));
    assert_eq!(item["login"]["uris"][0]["uri"], string(&kat, "uri").0);
    assert_eq!(item["login"]["password"], string(&kat, "password").0);

    // --redact (or OW_REDACT) keeps the item's shape and drops its secrets.
    let redacted = |args: &[&str]| {
        let mut cmd = ow_cmd(&dir);
        cmd.args(args)
            .env("BW_SESSION", &key)
            .env("OW_REDACT", "1")
            .stdin(std::process::Stdio::null());
        cmd.output().unwrap()
    };
    for out in [
        ow(&dir, session, &["get", "item", PLAIN_ID, "--redact"]),
        ow(&dir, session, &["list", "items", "--redact"]),
        redacted(&["get", "item", PLAIN_ID]),
        redacted(&["list", "items"]),
    ] {
        let text = ok(&out);
        assert!(!text.contains(string(&kat, "password").0));
        let value: Value = serde_json::from_str(&text).unwrap();
        let item = if value.is_array() { &value[0] } else { &value };
        assert_eq!(item["id"], PLAIN_ID);
        assert_eq!(item["login"]["username"], string(&kat, "username").0);
        assert_eq!(item["login"]["password"], Value::Null);
        assert_eq!(item["login"]["totp"], Value::Null);
        assert_eq!(item["notes"], Value::Null);
        assert_eq!(item["passwordHistory"], Value::Null);
    }
    for object in ["password", "totp", "notes"] {
        let out = redacted(&["get", object, PLAIN_ID]);
        assert!(!out.status.success(), "{object}");
        assert!(out.stdout.is_empty(), "{object}");
    }
    assert_eq!(
        ok(&redacted(&["get", "username", PLAIN_ID])),
        string(&kat, "username").0
    );
    assert!(
        !ow(&dir, session, &["get", "password", ORG_ID])
            .status
            .success()
    );

    // Unchanged revision date: no second `/api/sync` (the mock expects one).
    assert_eq!(ok(&ow(&dir, session, &["sync"])), "Syncing complete.\n");
    assert!(ok(&ow(&dir, session, &["sync", "--last"])).starts_with("20"));

    // Nothing in the state directory is plaintext.
    let disk = state_bytes(&dir);
    for secret in [
        string(&kat, "password").0,
        string(&kat, "username").0,
        string(&kat, "totp").0,
        string(&kat, "name").0,
        kat_str(&kat, "password"),
        ACCESS,
        REFRESH,
        key.as_str(),
    ] {
        assert!(!contains(&disk, secret), "{secret} is on disk");
    }

    // A wrong session key, no session key, then lock.
    assert!(!ow(&dir, Some("AAAA"), &["list", "items"]).status.success());
    let locked = ow(&dir, None, &["get", "password", PLAIN_ID]);
    assert!(!locked.status.success());
    assert_eq!(locked.stdout, b"");
    ok(&ow(&dir, session, &["lock"]));
    assert!(!ow(&dir, session, &["list", "items"]).status.success());
    assert_eq!(json_out(&ow(&dir, None, &["status"]))["status"], "locked");

    // Unlock is offline (no new token, no sync) and gives a new key.
    let key2 = ok(&ow(
        &dir,
        None,
        &["unlock", "--passwordenv", "OW_TEST_PASSWORD", "--raw"],
    ));
    assert_ne!(key2, key);
    assert_eq!(
        ok(&ow(&dir, Some(&key2), &["get", "password", PLAIN_ID])),
        string(&kat, "password").0
    );

    ok(&ow(&dir, Some(&key2), &["logout"]));
    assert_eq!(
        json_out(&ow(&dir, None, &["status"]))["status"],
        "unauthenticated"
    );
    assert!(!dir.join("cache").exists() || state_bytes(&dir.join("cache")).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_is_refused_offline() {
    let kat = kat();
    let server = server(&kat, 1).await;
    let dir = app_dir("wrong");
    login(&dir, &server);
    let out = ow_cmd(&dir)
        .args(["unlock", "--passwordenv", "OW_TEST_PASSWORD", "--raw"])
        .env("OW_TEST_PASSWORD", "not the password")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.stdout, b"");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secrets_on_argv_are_refused() {
    let dir = app_dir("argv");
    let refused = |args: &[&str]| {
        let out = ow(&dir, None, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!err.contains("hunter2"), "{err}");
        err
    };
    assert!(refused(&["login", "alice@example.org", "hunter2"]).contains("refused"));
    assert!(refused(&["unlock", "hunter2"]).contains("refused"));
    assert!(refused(&["list", "items", "--session", "hunter2"]).contains("BW_SESSION"));
    assert!(refused(&["create", "item", "aHVudGVyMg=="]).contains("stdin"));
    let _ = std::fs::remove_dir_all(&dir);
}

fn ow_stdin(dir: &Path, session: &str, args: &[&str], input: &[u8]) -> Output {
    use std::io::Write as _;
    let mut child = ow_cmd(dir)
        .args(args)
        .env("BW_SESSION", session)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn edit_round_trips_and_delete_trashes() {
    use std::io::Write as _;
    let kat = kat();
    // Login, then the sync after the delete.
    let server = server(&kat, 2).await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{PLAIN_ID}/delete")))
        .and(header("Authorization", format!("Bearer {ACCESS}").as_str()))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let dir = app_dir("write");
    let key = login(&dir, &server);

    // `get item | encode | edit` with nothing changed: no request.
    let item = ok(&ow(&dir, Some(&key), &["get", "item", PLAIN_ID]));
    let encoded = ok(&ow_stdin(&dir, &key, &["encode"], item.as_bytes()));
    let edited = json_out(&ow_stdin(
        &dir,
        &key,
        &["edit", "item", PLAIN_ID],
        encoded.as_bytes(),
    ));
    assert_eq!(edited["id"], PLAIN_ID);

    // A broker's missing target is refused locally, without an API write.
    let mut child = ow_cmd(&dir)
        .args(["create", "item"])
        .env("BW_SESSION", &key)
        .env("OW_REQUIRE_TARGET", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(encoded.as_bytes())
        .unwrap();
    let refused = child.wait_with_output().unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("writes require organizationId"));
    assert_eq!(refused.stdout, [] as [u8; 0]);
    let requests = server.received_requests().await.unwrap();
    assert!(
        !requests
            .iter()
            .any(|r| r.url.path().starts_with("/api/ciphers"))
    );

    // Changes ow can't make yet are refused, not dropped.
    let mut with_notes: Value = serde_json::from_str(&item).unwrap();
    with_notes["notes"] = json!("a note");
    let encoded = ok(&ow_stdin(
        &dir,
        &key,
        &["encode"],
        with_notes.to_string().as_bytes(),
    ));
    let out = ow_stdin(&dir, &key, &["edit", "item", PLAIN_ID], encoded.as_bytes());
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("notes"));

    ok(&ow(&dir, Some(&key), &["delete", "item", PLAIN_ID]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn broker_patch_preserves_omitted_secrets_and_metadata() {
    use std::io::Write as _;
    let kat = kat();
    let server = server(&kat, 2).await;
    let original = sync_json(&kat)["ciphers"][0].clone();
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{PLAIN_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(original.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let dir = app_dir("patch");
    let key = login(&dir, &server);
    let patch = json!({"type":1,"login":{"username":"fixture-updated"}});
    let encoded = ok(&ow_stdin(
        &dir,
        &key,
        &["encode"],
        patch.to_string().as_bytes(),
    ));
    let mut child = ow_cmd(&dir)
        .args(["edit", "item", PLAIN_ID])
        .env("BW_SESSION", &key)
        .env("OW_PATCH_INPUT", "1")
        .env("OW_REDACT", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(encoded.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let redacted = json_out(&output);
    assert!(redacted["login"]["password"].is_null());
    let requests = server.received_requests().await.unwrap();
    let request = requests.iter().find(|r| r.method == "PUT").unwrap();
    let sent: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(sent["name"], original["name"]);
    assert_eq!(sent["login"]["password"], original["login"]["password"]);
    assert_eq!(sent["login"]["uris"], original["login"]["uris"]);
    assert_ne!(sent["login"]["username"], original["login"]["username"]);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn enforced_grant_target_refuses_overrides_and_outside_edits_without_http() {
    use std::io::Write as _;
    let server = server(&kat(), 1).await;
    let dir = app_dir("grant-target");
    let key = login(&dir, &server);
    let secret = "fixture-confidential-password";
    for (org, collections) in [
        ("other-org", vec!["fixture-collection"]),
        ("fixture-org", vec!["other-collection"]),
        (
            "fixture-org",
            vec!["fixture-collection", "other-collection"],
        ),
        // The target is allowed, but the existing personal item is outside it.
        ("fixture-org", vec!["fixture-collection"]),
    ] {
        for verb in ["create", "edit"] {
            if verb == "create" && org == "fixture-org" && collections == ["fixture-collection"] {
                continue;
            }
            let item = json!({"type":1,"organizationId":org,"collectionIds":collections,"name":"fixture","login":{"password":secret}});
            let encoded = ok(&ow_stdin(
                &dir,
                &key,
                &["encode"],
                item.to_string().as_bytes(),
            ));
            let mut command = ow_cmd(&dir);
            command.args([verb, "item"]);
            if verb == "edit" {
                command.arg(PLAIN_ID);
            }
            let mut child = command
                .env("BW_SESSION", &key)
                .arg("--enforce-target")
                .env("OW_ORGANIZATION_ID", "fixture-org")
                .env("OW_COLLECTION_ID", "fixture-collection")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(encoded.as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(!output.status.success());
            assert_eq!(output.stdout, [] as [u8; 0]);
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains("scope") || error.contains("moving an item"),
                "{error}"
            );
            assert!(!error.contains(secret) && !error.contains(&encoded));
        }
    }
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path().starts_with("/api/ciphers"))
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// The item with a value in every field `ow` can print.
const FULL_ID: &str = "99999999-9999-4999-8999-999999999999";
const PAST: &str = "2025-01-02T03:04:05.000Z";
const ATTACHMENT_URL: &str = "https://files.example.com/a/b?token=attachment-link-token";

/// Login URIs, with what `--redact` prints for each.
const URIS: [(&str, Option<&str>); 9] = [
    ("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP", None),
    (
        "https://uri-user:uri-pass@example.com:8443/app?token=uri-token#uri-fragment",
        Some("https://example.com:8443"),
    ),
    (
        "https://example.com/uri-path?token=uri-token",
        Some("https://example.com"),
    ),
    (
        "https://example.com/callback#uri-fragment",
        Some("https://example.com"),
    ),
    ("bare.example.com", None),
    (r"^https://.*\.example\.com/uri-regex$", None),
    ("uri unparsable text", None),
    ("androidapp://com.example.uri-app", None),
    ("data:text/plain,uri-data", None),
];

/// The id of the login that has only `URIS[index]`.
fn uri_id(index: usize) -> String {
    format!("aaaaaaaa-aaaa-4aaa-8aaa-{index:012}")
}

fn attachment_key() -> SymmetricKey {
    SymmetricKey::from_bytes(&[7; 64]).unwrap()
}

/// The full item (login, card, identity and SSH key in one, so one item has
/// every field), one login for each of [`URIS`], and one with no URI.
fn full_sync(kat: &Value) -> Value {
    let user_key = user_key(kat);
    let enc = |text: &str| {
        EncString::encrypt(&user_key, text.as_bytes())
            .unwrap()
            .to_string()
    };
    let wrapped_key = EncString::encrypt(&user_key, attachment_key().to_bytes().as_ref())
        .unwrap()
        .to_string();
    let uris: Vec<Value> = URIS
        .iter()
        .map(|(uri, _)| json!({ "uri": enc(uri), "match": 4 }))
        .collect();
    let mut ciphers = vec![json!({
        "id": FULL_ID, "organizationId": null, "folderId": FOLDER, "type": 1,
        "name": enc("Full item"), "notes": enc("secret-notes"), "favorite": true, "reprompt": 1,
        "login": {
            "username": enc("alice"), "password": enc("secret-password"),
            "totp": enc("secret-totp"), "uris": uris, "passwordRevisionDate": PAST,
            "fido2Credentials": [{
                "credentialId": enc("secret-passkey-id"), "keyValue": enc("secret-passkey"),
                "rpId": enc("example.com"), "userName": enc("alice"),
            }],
        },
        "secureNote": { "type": 0 },
        "card": { "number": enc("secret-card-number"), "code": enc("secret-card-code") },
        "identity": { "ssn": enc("secret-ssn"), "firstName": enc("secret-first-name") },
        "sshKey": {
            "privateKey": enc("secret-ssh-private"), "publicKey": enc("secret-ssh-public"),
            "keyFingerprint": enc("secret-ssh-fingerprint"),
        },
        "fields": [
            { "name": enc("Text field"), "value": enc("secret-field-text"), "type": 0 },
            { "name": enc("Hidden field"), "value": enc("secret-field-hidden"), "type": 1 },
        ],
        "passwordHistory": [{ "password": enc("secret-old-password"), "lastUsedDate": PAST }],
        "attachments": [{
            "id": "attachment-1", "fileName": enc("recovery.txt"), "key": wrapped_key,
            "size": "42", "url": ATTACHMENT_URL,
        }],
        "collectionIds": [], "creationDate": PAST, "revisionDate": REV, "deletedDate": null,
    })];
    let login = |id: String, uris: Value| {
        json!({
            "id": id, "organizationId": null, "type": 1, "name": enc("One URI"),
            "login": { "uris": uris }, "revisionDate": REV,
        })
    };
    for (index, (uri, _)) in URIS.iter().enumerate() {
        ciphers.push(login(uri_id(index), json!([{ "uri": enc(uri) }])));
    }
    ciphers.push(login(uri_id(URIS.len()), json!([])));
    sync_with(kat, &ciphers)
}

/// The full item as `ow` prints it with no `--redact`.
fn full_item() -> Value {
    use base64::Engine as _;
    let key = base64::engine::general_purpose::STANDARD.encode(attachment_key().to_bytes());
    let uris: Vec<Value> = URIS
        .iter()
        .map(|(uri, _)| json!({ "match": 4, "uri": uri }))
        .collect();
    json!({
        "attachments": [{
            "id": "attachment-1", "fileName": "recovery.txt", "key": key, "size": "42",
            "url": ATTACHMENT_URL,
        }],
        "passwordHistory": [{ "lastUsedDate": PAST, "password": "secret-old-password" }],
        "revisionDate": REV, "creationDate": PAST, "deletedDate": null, "object": "item",
        "id": FULL_ID, "organizationId": null, "folderId": FOLDER, "type": 1, "reprompt": 1,
        "name": "Full item", "notes": "secret-notes", "favorite": true,
        "login": {
            "fido2Credentials": [], "uris": uris, "username": "alice",
            "password": "secret-password", "totp": "secret-totp", "passwordRevisionDate": PAST,
        },
        "secureNote": { "type": 0 },
        "card": { "number": "secret-card-number", "code": "secret-card-code" },
        "identity": { "ssn": "secret-ssn", "firstName": "secret-first-name" },
        "sshKey": {
            "privateKey": "secret-ssh-private", "publicKey": "secret-ssh-public",
            "keyFingerprint": "secret-ssh-fingerprint",
        },
        "fields": [
            { "name": "Text field", "value": "secret-field-text", "type": 0, "linkedId": null },
            { "name": "Hidden field", "value": "secret-field-hidden", "type": 1, "linkedId": null },
        ],
        "collectionIds": [],
    })
}

/// The full item as `ow` prints it with `--redact`.
fn full_item_redacted() -> Value {
    let uris: Vec<Value> = URIS
        .iter()
        .map(|(_, printed)| json!({ "match": 4, "uri": printed }))
        .collect();
    json!({
        "attachments": [{
            "id": "attachment-1", "fileName": "recovery.txt", "key": null, "size": "42",
            "url": null,
        }],
        "passwordHistory": null,
        "revisionDate": REV, "creationDate": PAST, "deletedDate": null, "object": "item",
        "id": FULL_ID, "organizationId": null, "folderId": FOLDER, "type": 1, "reprompt": 1,
        "name": "Full item", "notes": null, "favorite": true,
        "login": {
            "fido2Credentials": [], "uris": uris, "username": "alice",
            "password": null, "totp": null, "passwordRevisionDate": PAST,
        },
        "secureNote": { "type": 0 },
        "card": { "number": null, "code": null },
        "identity": { "ssn": null, "firstName": null },
        "sshKey": { "privateKey": null, "publicKey": null, "keyFingerprint": null },
        "fields": [
            { "name": "Text field", "value": null, "type": 0, "linkedId": null },
            { "name": "Hidden field", "value": null, "type": 1, "linkedId": null },
        ],
        "collectionIds": [],
    })
}

/// `ow` with `OW_REDACT=1`.
fn ow_redacted(dir: &Path, session: &str, args: &[&str]) -> Output {
    ow_cmd(dir)
        .args(args)
        .env("BW_SESSION", session)
        .env("OW_REDACT", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn redact_drops_every_secret_and_cuts_uris() {
    let kat = kat();
    let server = server_with(&kat, 1, full_sync(&kat)).await;
    let dir = app_dir("redact");
    let key = login(&dir, &server);

    let got = ok(&ow_redacted(&dir, &key, &["get", "item", FULL_ID]));
    let listed = ok(&ow_redacted(&dir, &key, &["list", "items"]));
    let attachment_key = full_item()["attachments"][0]["key"].clone();
    for text in [&got, &listed] {
        for secret in [
            "secret-",
            "link-token",
            "uri-user",
            "uri-pass",
            "uri-token",
            "uri-fragment",
            "uri-regex",
            "uri-path",
            "uri-app",
            "bare.example",
            "uri-data",
            "uri unparsable",
            "otpauth",
            "JBSWY3DPEHPK3PXP",
            attachment_key.as_str().unwrap(),
        ] {
            assert!(!text.contains(secret), "{secret} is in {text}");
        }
    }
    let got: Value = serde_json::from_str(&got).unwrap();
    assert_eq!(got, full_item_redacted());
    let listed: Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(listed[0], full_item_redacted());

    for (index, (uri, printed)) in URIS.iter().enumerate() {
        assert_eq!(
            listed[index + 1]["login"]["uris"][0]["uri"],
            json!(printed),
            "{uri}"
        );
        let out = ow_redacted(&dir, &key, &["get", "uri", &uri_id(index)]);
        if let Some(printed) = printed {
            assert_eq!(ok(&out), *printed, "{uri}");
        } else {
            assert_eq!(out.status.code(), Some(1), "{uri}");
            assert_eq!(out.stdout, b"", "{uri}");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains("--redact withholds the item's URIs"), "{err}");
            assert!(!err.contains(uri), "{err}");
        }
    }
    // The first URI that isn't withheld, when an earlier one is.
    assert_eq!(
        ok(&ow_redacted(&dir, &key, &["get", "uri", FULL_ID])),
        URIS[1].1.unwrap()
    );
    // No URI at all is still "not found".
    let out = ow_redacted(&dir, &key, &["get", "uri", &uri_id(URIS.len())]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not found"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn output_without_redact_is_as_stored() {
    let kat = kat();
    let server = server_with(&kat, 1, full_sync(&kat)).await;
    let dir = app_dir("no-redact");
    let key = login(&dir, &server);
    let session = Some(key.as_str());
    assert_eq!(
        json_out(&ow(&dir, session, &["get", "item", FULL_ID])),
        full_item()
    );
    assert_eq!(
        json_out(&ow(&dir, session, &["list", "items"]))[0],
        full_item()
    );
    for (index, (uri, _)) in URIS.iter().enumerate() {
        assert_eq!(
            ok(&ow(&dir, session, &["get", "uri", &uri_id(index)])),
            *uri
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The synthetic user key of the fixtures.
fn user_key(kat: &Value) -> SymmetricKey {
    let bytes: Vec<u8> = kat_str(kat, "user_key")
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    SymmetricKey::from_bytes(&bytes).unwrap()
}

fn sync_with(kat: &Value, ciphers: &[Value]) -> Value {
    json!({
        "object": "sync",
        "profile": { "id": USER_ID, "email": kat_str(kat, "email"), "key": kat_str(kat, "protected_key_argon2id") },
        "folders": [],
        "ciphers": ciphers,
    })
}

/// Item types: login, secure note, card, identity, SSH key, and one `ow`
/// doesn't know.
const TYPES: [u8; 6] = [1, 2, 3, 4, 5, 99];

fn type_id(kind: u8) -> String {
    format!("bbbbbbbb-bbbb-4bbb-8bbb-{kind:012}")
}

/// An item of type `kind` with a `marker-<type>-<field>` in every secret
/// field, and the markers that `ow` prints without `--redact`.
fn marked_item(key: &SymmetricKey, kind: u8) -> (Value, Vec<String>) {
    let encrypt = |text: &str| {
        EncString::encrypt(key, text.as_bytes())
            .unwrap()
            .to_string()
    };
    let mut printed = Vec::new();
    let mut plain = |field: &str| {
        let marker = format!("marker-{kind}-{field}");
        printed.push(marker.clone());
        marker
    };
    let link = format!(
        "https://files.example.com/{}?token={}",
        plain("link-path"),
        plain("link-token")
    );
    let mut secret = |field: &str| encrypt(&plain(field));
    let mut item = json!({
        "id": type_id(kind), "organizationId": null, "type": kind,
        "name": encrypt(&format!("Item {kind}")), "notes": secret("notes"),
        "fields": [
            { "name": encrypt("Text"), "value": secret("field-text"), "type": 0 },
            { "name": encrypt("Hidden"), "value": secret("field-hidden"), "type": 1 },
            { "name": encrypt("Boolean"), "value": secret("field-boolean"), "type": 2 },
        ],
        "passwordHistory": [{ "password": secret("history"), "lastUsedDate": PAST }],
        "attachments": [{
            "id": "attachment-1", "fileName": encrypt("file.txt"), "size": "42", "url": link,
            "key": EncString::encrypt(key, attachment_key().to_bytes().as_ref()).unwrap().to_string(),
        }],
        "revisionDate": REV,
    });
    let mut section = |names: &[&str]| -> Value {
        names
            .iter()
            .map(|name| ((*name).to_owned(), json!(secret(name))))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    match kind {
        1 => {
            let mut login = section(&["password", "totp"]);
            login["username"] = json!(encrypt("alice"));
            let web = format!(
                "https://{}:{}@example.com/{}?token={}#{}",
                plain("uri-user"),
                plain("uri-pass"),
                plain("uri-path"),
                plain("uri-query"),
                plain("uri-fragment")
            );
            let other = format!("otpauth://totp/Example?secret={}", plain("uri-otpauth"));
            let regex = format!("^https://.*/{}$", plain("uri-regex"));
            login["uris"] = json!([
                { "uri": encrypt(&other), "match": null },
                { "uri": encrypt(&regex), "match": 4 },
                { "uri": encrypt(&web), "match": 0 },
            ]);
            // Never printed, so not in `printed`.
            login["fido2Credentials"] = json!([{
                "credentialId": encrypt("marker-1-passkey-id"),
                "keyValue": encrypt("marker-1-passkey"),
            }]);
            item["login"] = login;
        }
        2 => item["secureNote"] = json!({ "type": 0 }),
        3 => {
            item["card"] = section(&[
                "cardholderName",
                "brand",
                "number",
                "expMonth",
                "expYear",
                "code",
            ]);
        }
        4 => {
            item["identity"] = section(&[
                "title",
                "firstName",
                "middleName",
                "lastName",
                "address1",
                "address2",
                "address3",
                "city",
                "state",
                "postalCode",
                "country",
                "company",
                "email",
                "phone",
                "ssn",
                "username",
                "passportNumber",
                "licenseNumber",
            ]);
        }
        5 => item["sshKey"] = section(&["privateKey", "publicKey", "keyFingerprint"]),
        // Never printed either.
        _ => item["unknown"] = json!({ "value": "marker-99-unknown" }),
    }
    (item, printed)
}

#[tokio::test(flavor = "multi_thread")]
async fn redact_prints_no_secret_of_any_item_type() {
    use base64::Engine as _;
    let kat = kat();
    let user = user_key(&kat);
    let (items, printed): (Vec<Value>, Vec<Vec<String>>) =
        TYPES.iter().map(|kind| marked_item(&user, *kind)).unzip();
    let server = server_with(&kat, 1, sync_with(&kat, &items)).await;
    let dir = app_dir("redact-types");
    let key = login(&dir, &server);
    let file_key = base64::engine::general_purpose::STANDARD.encode(attachment_key().to_bytes());

    let assert_clean = |args: &[&str], out: &Output| {
        for text in [&out.stdout, &out.stderr] {
            let text = String::from_utf8_lossy(text);
            assert!(!text.contains("marker-"), "{args:?}: {text}");
            assert!(!text.contains(&file_key), "{args:?}: {text}");
        }
    };
    let list = ["list", "items"];
    let listed = ow_redacted(&dir, &key, &list);
    assert_clean(&list, &listed);
    assert_eq!(json_out(&listed).as_array().unwrap().len(), TYPES.len());
    let listed_plain = ok(&ow(&dir, Some(&key), &list));

    for (kind, markers) in TYPES.iter().zip(&printed) {
        let id = type_id(*kind);
        // The markers are there to be found: they print without `--redact`.
        let plain = ok(&ow(&dir, Some(&key), &["get", "item", &id]));
        for marker in markers {
            assert!(plain.contains(marker), "{marker}");
            assert!(listed_plain.contains(marker), "{marker}");
        }
        assert!(plain.contains(&file_key));

        let got = ow_redacted(&dir, &key, &["get", "item", &id]);
        assert_clean(&["get", "item", &id], &got);
        let got = json_out(&got);
        assert_eq!(got["type"], *kind);
        assert_eq!(got["name"], format!("Item {kind}"));
        assert_eq!(got["fields"][1]["name"], "Hidden");
        assert_eq!(got["attachments"][0]["fileName"], "file.txt");
        for object in ["password", "totp", "notes", "username", "uri"] {
            let args = ["get", object, &id];
            assert_clean(&args, &ow_redacted(&dir, &key, &args));
        }

        // `edit` prints the item too, here with nothing to change. It takes
        // only logins.
        if *kind != 1 {
            continue;
        }
        let patch = json!({ "type": kind }).to_string();
        let encoded = ok(&ow_stdin(&dir, &key, &["encode"], patch.as_bytes()));
        let args = ["edit", "item", &id];
        let edited = ow_redacted_patch(&dir, &key, &args, encoded.as_bytes());
        assert_clean(&args, &edited);
        assert_eq!(json_out(&edited), got);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn redacted_search_matches_only_what_is_printed() {
    const LINK: &str =
        "https://find-user:find-pass@example.com/find-path?code=find-query#find-fragment";
    const NOTHING: &str = "matches-nothing";
    let kat = kat();
    let user = user_key(&kat);
    let encrypt = |text: &str| {
        EncString::encrypt(&user, text.as_bytes())
            .unwrap()
            .to_string()
    };
    let items: Vec<Value> = [
        ("Reset link", "alice", LINK),
        ("Withheld", "carol", "app://find-both.example/find-withheld"),
        ("Named find-both", "bob", "https://other.example/"),
        (
            "Malformed",
            "dave",
            "https://find-malformed:1234/x@example.com",
        ),
    ]
    .iter()
    .enumerate()
    .map(|(index, (name, username, uri))| {
        json!({
            "id": uri_id(index), "organizationId": null, "type": 1, "name": encrypt(name),
            "login": { "username": encrypt(username), "uris": [{ "uri": encrypt(uri) }] },
            "revisionDate": REV,
        })
    })
    .collect();
    let server = server_with(&kat, 1, sync_with(&kat, &items)).await;
    let dir = app_dir("redact-search");
    let key = login(&dir, &server);
    let ids = |out: &Output| -> Vec<String> {
        json_out(out)
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let search = |text: &str| {
        ids(&ow_redacted(
            &dir,
            &key,
            &["list", "items", "--search", text],
        ))
    };
    let search_plain =
        |text: &str| ids(&ow(&dir, Some(&key), &["list", "items", "--search", text]));

    // Text that is stored but not printed: the same result as text that is
    // in no item, from every command that searches.
    for (index, hidden) in [
        (0, "find-path"),
        (0, "find-query"),
        (0, "find-fragment"),
        (0, "find-user"),
        (0, "find-pass"),
        (0, "FIND-PATH"),
        (0, "@example.com"),
        (0, "https://example.com/"),
        (0, "example.com/f"),
        (1, "find-withheld"),
        (1, "app://"),
        (3, "find-malformed"),
        (3, "1234"),
    ] {
        // The one text here that no stored URI has as such.
        if hidden != "https://example.com/" {
            assert!(search_plain(hidden).contains(&uri_id(index)), "{hidden}");
        }
        assert_eq!(search(hidden), [""; 0], "{hidden}");
        for object in ["item", "username", "uri", "password", "totp", "notes"] {
            let got = ow_redacted(&dir, &key, &["get", object, hidden]);
            assert_eq!(got.status.code(), Some(1), "{object} {hidden}");
            assert_eq!(got, ow_redacted(&dir, &key, &["get", object, NOTHING]));
            assert!(String::from_utf8_lossy(&got.stderr).contains("not found"));
        }
    }

    // What is printed is still found.
    for text in ["example.com", "HTTPS://Example.com", "reset", "alice"] {
        assert_eq!(search(text), [uri_id(0)], "{text}");
        let got = ow_redacted(&dir, &key, &["get", "username", text]);
        assert_eq!(ok(&got), "alice", "{text}");
        let got = ow_redacted(&dir, &key, &["get", "uri", text]);
        assert_eq!(ok(&got), "https://example.com", "{text}");
        let got = json_out(&ow_redacted(&dir, &key, &["get", "item", text]));
        assert_eq!(got["id"], uri_id(0), "{text}");
    }

    // An item that matches only in a withheld URI doesn't make another
    // one's match ambiguous.
    assert_eq!(search("find-both"), [uri_id(2)]);
    let got = ow_redacted(&dir, &key, &["get", "username", "find-both"]);
    assert_eq!(ok(&got), "bob");

    // Without `--redact`, the whole stored URI matches.
    assert_eq!(search_plain("find-both"), [uri_id(1), uri_id(2)]);
    let both = ow(&dir, Some(&key), &["get", "username", "find-both"]);
    assert_eq!(both.status.code(), Some(1));
    let err = String::from_utf8_lossy(&both.stderr);
    assert!(
        err.contains(&uri_id(1)) && err.contains(&uri_id(2)),
        "{err}"
    );
    for text in ["find-path", "find-query", "find-fragment", "find-pass"] {
        let got = ow(&dir, Some(&key), &["get", "uri", text]);
        assert_eq!(ok(&got), LINK, "{text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// [`ow_redacted`] with a partial item on stdin.
fn ow_redacted_patch(dir: &Path, session: &str, args: &[&str], input: &[u8]) -> Output {
    use std::io::Write as _;
    let mut child = ow_cmd(dir)
        .args(args)
        .env("BW_SESSION", session)
        .env("OW_REDACT", "1")
        .env("OW_PATCH_INPUT", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn redact_cuts_one_time_links_to_the_host() {
    const CODE: &str = "0net1me-c0de";
    let links = [
        // The code in the query, in the path and in the fragment.
        (
            format!("https://link-user:link-pass@example.com/password-reset?code={CODE}"),
            Some("https://example.com"),
        ),
        (
            format!("https://link-user:link-pass@example.com:8443/password-reset/{CODE}"),
            Some("https://example.com:8443"),
        ),
        (
            format!("http://link-user:link-pass@example.com/password-reset#{CODE}"),
            Some("http://example.com"),
        ),
        // Not http or https.
        (
            format!("app://example.com/password-reset?code={CODE}"),
            None,
        ),
        (format!("app://example.com/password-reset/{CODE}"), None),
        (format!("app://example.com/password-reset#{CODE}"), None),
        (format!("example.com/password-reset?code={CODE}"), None),
    ];
    let kat = kat();
    let user = user_key(&kat);
    let encrypt = |text: &str| {
        EncString::encrypt(&user, text.as_bytes())
            .unwrap()
            .to_string()
    };
    let items: Vec<Value> = links
        .iter()
        .enumerate()
        .map(|(index, (link, _))| {
            json!({
                "id": uri_id(index), "organizationId": null, "type": 1, "name": encrypt("Link"),
                "login": { "uris": [{ "uri": encrypt(link) }] }, "revisionDate": REV,
            })
        })
        .collect();
    let server = server_with(&kat, 1, sync_with(&kat, &items)).await;
    let dir = app_dir("redact-links");
    let key = login(&dir, &server);
    let run = |args: &[&str]| {
        let out = ow_redacted(&dir, &key, args);
        for text in [&out.stdout, &out.stderr] {
            let text = String::from_utf8_lossy(text);
            for part in [CODE, "link-user", "link-pass", "password-reset"] {
                assert!(!text.contains(part), "{args:?}: {text}");
            }
        }
        out
    };

    let listed = json_out(&run(&["list", "items"]));
    for (index, (link, printed)) in links.iter().enumerate() {
        let id = uri_id(index);
        let got = json_out(&run(&["get", "item", &id]));
        assert_eq!(got["login"]["uris"][0]["uri"], json!(printed), "{link}");
        assert_eq!(listed[index], got, "{link}");
        let value = run(&["get", "uri", &id]);
        if let Some(printed) = printed {
            assert_eq!(ok(&value), *printed, "{link}");
        } else {
            assert_eq!(value.status.code(), Some(1), "{link}");
            assert_eq!(value.stdout, b"", "{link}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
