use super::*;

#[test]
fn every_policy_key_is_one_this_server_says_how_it_keeps() {
    let policy = POLICY.as_ref().unwrap();
    let mut generated: Vec<&str> = policy.keys().map(String::as_str).collect();
    generated.sort_unstable();
    let mut handled: Vec<&str> = POLICY_KEYS.iter().map(|(key, _)| *key).collect();
    handled.sort_unstable();
    assert_eq!(
        generated, handled,
        "a policy key TypeScript added needs a decision here"
    );
    // The per-request keys are this server's to add, never the fixture's.
    for key in ["mails", "cost", "marketing", "billable", "claim"] {
        assert!(!policy.contains_key(key), "{key}");
    }
}

fn owned(body: &str, key: Option<&str>) -> Send {
    send::owned(body.as_bytes(), key).unwrap()
}

const BODY: &str = r#"{"from":"Sender@Example.COM","to":["a@example.net","b@example.net"],"cc":["c@example.org"],"subject":"Hello","text":"Hi there","region":"eu-west-1"}"#;

#[test]
fn the_parameters_are_the_generated_policy_and_this_send() {
    let send = owned(BODY, Some("k1"));
    let (rows, policy, claim) = parameters(&send, "email_1").unwrap();
    assert_eq!(
        rows,
        serde_json::from_str::<Value>(&send.rows("email_1")).unwrap()
    );
    let mut expected = POLICY.clone().unwrap();
    expected.insert("mails".into(), json!([{"host":"example.com","region":"eu-west-1","kind":"transactional","attachments":[],"bodyBytes":13,"duplicate":false,"invalid":false,"oversize":false}]));
    expected.insert("cost".into(), 0.into());
    expected.insert("marketing".into(), 0.into());
    expected.insert("billable".into(), 3.into());
    assert_eq!(policy, Value::Object(expected));
    let (key, hash, claim) = claim.unwrap();
    assert_eq!((key.as_str(), hash.as_str()), ("k1", send.hash().as_str()));
    assert_eq!(
        claim,
        json!({"claim":{"path":"/v1/emails/send","key":"k1","hash":send.hash(),"receipt":{"id":"email_1","status":"queued","simulated":true}}})
    );
    assert!(
        parameters(&owned(BODY, None), "email_1")
            .unwrap()
            .2
            .is_none()
    );
}

#[test]
fn the_wake_is_the_first_mails_account_and_region() {
    let decision = |text: &str| serde_json::from_str::<Map<String, Value>>(text).unwrap();
    for (text, key) in [
        (
            r#"{"mails":[{"region":"us-east-1","connection":null}]}"#,
            Some(":us-east-1"),
        ),
        (
            r#"{"mails":[{"region":"us-east-2","connection":{"aws_account_id":"1111"}}]}"#,
            Some("1111:us-east-2"),
        ),
        (
            r#"{"mails":[{"region":"us-east-2","connection":{"kind":"shared"}}]}"#,
            Some(":us-east-2"),
        ),
        (r#"{"mails":[{"connection":null}]}"#, None),
        (r#"{"mails":[]}"#, None),
        (r#"{}"#, None),
    ] {
        assert_eq!(wake_key(&decision(text)).as_deref(), key, "{text}");
    }
}

#[test]
fn truthiness_is_javascripts() {
    for (value, expected) in [
        (None, false),
        (Some(json!(null)), false),
        (Some(json!(false)), false),
        (Some(json!(0)), false),
        (Some(json!(0.0)), false),
        (Some(json!("")), false),
        (Some(json!(true)), true),
        (Some(json!(1)), true),
        (Some(json!("0")), true),
        (Some(json!([])), true),
        (Some(json!({})), true),
    ] {
        assert_eq!(truthy(value.as_ref()), expected, "{value:?}");
    }
}

/// The row reading order of the contract: an ended key before a sender, a sender before a grant, a grant before the
/// charge, the charge before the permission, the permission before the decision.
#[test]
fn the_row_is_read_in_the_contracts_order() {
    let send = owned(BODY, Some("k1"));
    let key = |permissions: &[&str]| crate::auth::tests::key(permissions, &[]);
    let row = |key, decision: Option<Value>| {
        Some(SendRow {
            key,
            decision,
            ineligible: None,
        })
    };
    let allowed = json!({"allowed": true, "mails": [{"region": "eu-west-1"}]});
    let refused = |read: Read| match read {
        Read::Refused(failure) => (failure.status.as_u16(), failure.code),
        other => panic!("{other:?}"),
    };
    let decided = |read: Read| match read {
        Read::Decided { result, .. } => result.map_err(|failure| failure.code),
        other => panic!("{other:?}"),
    };
    assert_eq!(refused(read(None, &send, "e", 0)), (401, "AUTH_INVALID"));
    let mut ended = key(&["manage"]);
    (ended.ended, ended.grant_id, ended.expires_at) = (
        true,
        Some("g".into()),
        Some("2026-01-01 00:00:00+00".into()),
    );
    assert_eq!(
        refused(read(row(ended, Some(allowed.clone())), &send, "e", 0)),
        (401, "AUTH_INVALID")
    );
    let mut ended_sender = key(&["manage"]);
    (ended_sender.ended, ended_sender.sender_id) = (true, Some("snd_1".into()));
    ended_sender.expires_at = Some("2026-01-01 00:00:00+00".into());
    assert_eq!(
        refused(read(
            row(ended_sender, Some(allowed.clone())),
            &send,
            "e",
            0
        )),
        (401, "AUTH_INVALID")
    );
    let mut sender = key(&["manage"]);
    sender.sender_id = Some("snd_1".into());
    assert_eq!(
        read(row(sender, Some(allowed.clone())), &send, "e", 0),
        Read::Sender
    );
    let mut sender_grant = key(&["manage"]);
    (sender_grant.sender_id, sender_grant.grant_id) = (Some("snd_1".into()), Some("g".into()));
    assert_eq!(
        read(row(sender_grant, Some(allowed.clone())), &send, "e", 0),
        Read::Sender
    );
    let mut grant = key(&["manage"]);
    (grant.grant_id, grant.used) = (Some("g".into()), None);
    assert_eq!(
        read(row(grant, Some(allowed.clone())), &send, "e", 0),
        Read::Grant
    );
    let mut uncharged = key(&[]);
    uncharged.used = None;
    assert_eq!(
        decided(read(row(uncharged, Some(allowed.clone())), &send, "e", 0)),
        Err("IDEMPOTENCY_IN_PROGRESS")
    );
    let mut over = key(&[]);
    over.used = Some(1201);
    assert_eq!(
        refused(read(row(over, Some(allowed.clone())), &send, "e", 0)),
        (429, "REQUEST_RATE_LIMITED")
    );
    assert_eq!(
        decided(read(
            row(key(&["read"]), Some(allowed.clone())),
            &send,
            "e",
            0
        )),
        Err("PERMISSION_DENIED")
    );
    assert_eq!(
        decided(read(row(key(&["send"]), None), &send, "e", 0)),
        Err("INTERNAL_ERROR")
    );
    let Read::Decided {
        workspace,
        result,
        wake,
        note,
    } = read(row(key(&["send"]), Some(allowed)), &send, "email_1", 0)
    else {
        panic!()
    };
    assert_eq!(
        (
            workspace.as_str(),
            result,
            wake.first().map(String::as_str),
            note
        ),
        (
            "ws_0",
            Ok(send.response("email_1")),
            Some(":eu-west-1"),
            None
        )
    );
}

#[test]
fn a_batch_wakes_each_region_its_mails_resolved_to_as_the_fixture_does() {
    let file: Value =
        serde_json::from_str(include_str!("../../fixtures/send/vectors-batch.json")).unwrap();
    let mut checked = 0;
    for vector in file["vectors"].as_array().unwrap() {
        let wake = &vector["typescript"]["wake"];
        if wake.is_null() {
            continue;
        }
        // The fixture's fake row: each mail in the region it asked for, else us-east-1.
        let body: Value = serde_json::from_str(vector["body"].as_str().unwrap()).unwrap();
        let mails: Vec<Value> = body["emails"].as_array().unwrap().iter()
            .map(|mail| json!({"region": mail["region"].as_str().unwrap_or("us-east-1"), "binding": null, "connection": null}))
            .collect();
        let decision = json!({"allowed": true, "mails": mails});
        assert_eq!(
            Value::from(wake_keys(decision.as_object().unwrap())),
            *wake,
            "{}",
            vector["name"]
        );
        checked += 1;
    }
    assert_eq!(checked, 44);
}

#[test]
fn a_database_code_reaches_a_log_line_only_as_a_refusal_code() {
    let nasty = format!("lower@case\n{}", "X".repeat(200));
    let decision = json!({"allowed": false, "code": nasty, "item": 7});
    let (failure, note) = refusal(decision.as_object().unwrap(), true, 3);
    assert_eq!(failure, Failure::internal());
    assert_eq!(note, Some(("ADMISSION_REFUSAL_UNREPRODUCED", None)));
    let decision = json!({"allowed": false, "code": "REGION_NOT_CONFIGURED", "item": 7});
    let (_, note) = refusal(decision.as_object().unwrap(), true, 3);
    assert_eq!(
        note,
        Some((
            "ADMISSION_REFUSAL_UNREPRODUCED",
            Some("REGION_NOT_CONFIGURED".to_owned())
        ))
    );
    // SENDER_DOMAIN_NOT_ASSIGNED: the three answers admission.ts gives, in its words.
    let not_assigned = |decision: Value| {
        let (failure, note) = refusal(decision.as_object().unwrap(), true, 3);
        assert_eq!(
            (failure.status.as_u16(), failure.code, failure.retryable),
            (403, "SENDER_DOMAIN_NOT_ASSIGNED", false)
        );
        assert_eq!((failure.field, failure.item), (Some("from"), Some(1)));
        assert!(failure.required.is_none());
        assert_eq!(note, None);
        failure.message
    };
    let decision = json!({"allowed": false, "code": "SENDER_DOMAIN_NOT_ASSIGNED", "item": 1, "owner": "snd_owner", "sender": null});
    assert_eq!(
        not_assigned(decision),
        "This domain is assigned to sender snd_owner: send as that sender (senderId, or a key made for it)."
    );
    let decision = json!({"allowed": false, "code": "SENDER_DOMAIN_NOT_ASSIGNED", "item": 1, "owner": "", "sender": "snd_child"});
    assert_eq!(
        not_assigned(decision),
        "This domain isn't assigned to sender snd_child: it sends only from its own domains (updateSender domains)."
    );
    let decision = json!({"allowed": false, "code": "SENDER_DOMAIN_NOT_ASSIGNED", "item": 1, "owner": null, "sender": null});
    assert_eq!(
        not_assigned(decision),
        "This domain isn’t assigned to a sender."
    );
    // A sender paused is TypeScript's to answer: this mode does not reach it, and answers 500 naming the code.
    let decision = json!({"allowed": false, "code": "SENDER_PAUSED", "sender": "snd_1"});
    let (failure, note) = refusal(decision.as_object().unwrap(), true, 3);
    assert_eq!(failure, Failure::internal());
    assert_eq!(
        note,
        Some((
            "ADMISSION_REFUSAL_UNREPRODUCED",
            Some("SENDER_PAUSED".to_owned())
        ))
    );
    let decision = json!({"allowed": false, "code": nasty});
    let (_, note) = refusal(decision.as_object().unwrap(), true, 3);
    assert_eq!(note, Some(("ADMISSION_REFUSAL_UNKNOWN", None)));
}

#[test]
fn the_sender_codes_are_ones_typescript_answers() {
    for code in [
        "SENDER_NOT_FOUND",
        "SENDER_PAUSED",
        "SENDER_DOMAIN_NOT_ASSIGNED",
        "SENDER_LIMIT_REACHED",
    ] {
        assert!(TYPESCRIPT_REFUSALS.contains(&code), "{code}");
    }
}
