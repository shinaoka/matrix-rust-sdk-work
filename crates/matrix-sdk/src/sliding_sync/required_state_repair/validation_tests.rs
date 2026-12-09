use ruma::room_id;
use serde_json::{Value, json};

use super::*;

pub(super) fn full(room: &OwnedRoomId, kind: &str, content: Value, id: &str) -> Value {
    json!({"room_id":room,"type":kind,"state_key":"","event_id":id,"sender":"@example:localhost","origin_server_ts":1,"content":content})
}

#[cfg_attr(target_family = "wasm", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_family = "wasm"), test)]
fn validation_rejects_wrong_scope_content_missing_id_and_oversize() {
    let room = room_id!("!repair:localhost").to_owned();
    let candidate = Candidate { room: room.clone(), kind: StateEventType::RoomTopic };
    let valid = full(&room, "m.room.topic", json!({"topic":"current"}), "$valid:localhost");
    for invalid in [
        {
            let mut v = valid.clone();
            v["room_id"] = json!("!other:localhost");
            v
        },
        {
            let mut v = valid.clone();
            v["type"] = json!("m.room.name");
            v
        },
        {
            let mut v = valid.clone();
            v["state_key"] = json!("other");
            v
        },
        {
            let mut v = valid.clone();
            v.as_object_mut().unwrap().remove("event_id");
            v
        },
        {
            let mut v = valid.clone();
            v["content"] = json!({"topic":12});
            v
        },
        full(
            &room,
            "m.room.topic",
            json!({"topic":"x".repeat(MAX_EVENT_BYTES)}),
            "$oversize:localhost",
        ),
    ] {
        assert!(validated(Raw::new(&invalid).unwrap().cast_unchecked(), &candidate).is_none());
    }
    assert!(validated(Raw::new(&valid).unwrap().cast_unchecked(), &candidate).is_some());
}
