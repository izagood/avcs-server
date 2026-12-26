//! How much memory JSON takes once it is parsed, by an estimate that is made without
//! parsing it into values. The store has the same one, with a higher limit: see
//! [`MAX_WEIGHT`](avcs_core::MAX_WEIGHT). So whatever is taken here can be stored and read.

use std::cell::Cell;
use std::fmt;

use avcs_core::Value;
use avcs_core::weight::MIN_ITEMS;

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};

/// One value, wherever it is.
const VALUE: usize = 32;
/// The text of a string lies elsewhere.
const TEXT: usize = 16;
/// A list that has anything in it has room for at least so many values.
const ITEMS: usize = 4;
/// A node of a map. It has room for eleven entries, and about half of that is used.
const NODE: usize = 640;
const ENTRIES: usize = 6;

/// Whether `json` takes more than `most` bytes in memory, by a rough estimate. `false` for what is
/// no JSON: parsing it tells.
pub fn is_over(json: &[u8], most: usize) -> bool {
    let weight = Weight {
        sum: &Cell::new(0),
        most,
    };
    _ = weight.deserialize(&mut serde_json::Deserializer::from_slice(json));
    weight.sum.get() > most
}

#[derive(Clone, Copy)]
struct Weight<'a> {
    sum: &'a Cell<usize>,
    most: usize,
}

impl Weight<'_> {
    fn add<E: Error>(self, n: usize) -> Result<(), E> {
        self.sum.set(self.sum.get().saturating_add(n));
        match self.sum.get() > self.most {
            true => Err(E::custom("too much")),
            false => Ok(()),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Weight<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Weight<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("anything")
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<(), E> {
        self.add(VALUE + TEXT + text.len())
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        self.add(VALUE)
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        self.add(VALUE)
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        self.add(VALUE)
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        self.add(VALUE)
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        self.add(VALUE)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<(), A::Error> {
        self.add(VALUE)?;
        let mut items = 0;
        loop {
            // The first one makes room for the next few.
            let has_room = (1..ITEMS).contains(&items);
            if has_room {
                self.sum.set(self.sum.get() - VALUE);
            }
            if list.next_element_seed(self)?.is_none() {
                return if has_room { self.add(VALUE) } else { Ok(()) };
            }
            if items == 0 {
                self.add((ITEMS - 1) * VALUE)?;
            }
            items += 1;
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.add(VALUE)?;
        let mut entries = 0;
        while map.next_key_seed(self)?.is_some() {
            if entries % ENTRIES == 0 {
                self.add(NODE)?;
            }
            entries += 1;
            map.next_value_seed(self)?;
        }
        Ok(())
    }
}

/// What a reduction counts for a text besides the place of it.
fn text(len: usize) -> u64 {
    match len {
        0 => 0,
        len => (len as u64 + 8).next_multiple_of(16).max(32),
    }
}

/// What a reduction counts for a map with these entries.
pub(crate) fn footprint_of<'a>(entries: impl Iterator<Item = (&'a String, &'a Value)>) -> u64 {
    let (mut count, mut sum) = (0, 0);
    for (name, value) in entries {
        count += 1;
        sum += text(name.len()) + footprint(value);
    }
    let nodes = if count > 0 { (count * 128).max(640) } else { 0 };
    VALUE as u64 + nodes + sum
}

/// What a reduction counts for a value that it keeps. To be changed with the crates that reduce.
pub(crate) fn footprint(value: &Value) -> u64 {
    let more = match value {
        Value::Null | Value::Bool(_) | Value::Num(_) => 0,
        Value::Str(s) => text(s.len()),
        Value::Arr(items) if items.is_empty() => 0,
        Value::Arr(items) => {
            let spare = (MIN_ITEMS.saturating_sub(items.len()) * VALUE) as u64;
            spare + items.iter().map(footprint).sum::<u64>()
        }
        Value::Obj(map) => return footprint_of(map.iter()),
    };
    VALUE as u64 + more
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{BODY_BYTES, BODY_MEMORY};

    #[test]
    fn a_body_is_weighed_by_its_values() {
        let over = |json: &str| is_over(json.as_bytes(), BODY_MEMORY);
        let fill = |item: &str| {
            let n = BODY_BYTES / (item.len() + 1) - 1;
            format!("[{}]", vec![item; n].join(","))
        };
        for heavy in ["0", "{}", "[]", r#"{"":0}"#, r#""""#] {
            assert!(over(&fill(heavy)), "{heavy}");
        }
        // The longest lists of oids that fit in a body, and a large blob, pass.
        for kind in ["blob", "operation"] {
            assert!(!over(&fill(&format!("\"{kind}_{}\"", "0".repeat(32)))));
        }
        assert!(!over(&fill(&format!("\"{}\"", "x".repeat(BODY_BYTES / 2)))));
        assert!(!over("["));
    }

    #[test]
    fn the_estimate_is_that_of_the_store_and_the_characters_of_texts() {
        for (json, characters) in [
            ("[]", 0),
            ("[0]", 0),
            ("[0,[],[[1]]]", 0),
            ("[0,1,2,3]", 0),
            ("[0,1,2,3,[4,5,6,7,8]]", 0),
            (r#"{"ab":["c"],"d":{"e":[[],null]}}"#, 5),
        ] {
            let weight = avcs_core::Value::from_json(json).unwrap().weight() + characters;
            assert!(!is_over(json.as_bytes(), weight), "{json}");
            assert!(is_over(json.as_bytes(), weight - 1), "{json}");
        }
        const { assert!(BODY_MEMORY < avcs_core::MAX_WEIGHT) };
    }
}
