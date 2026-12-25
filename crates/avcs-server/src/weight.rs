//! How much memory JSON takes once it is parsed, by an estimate that is made without
//! parsing it into values.

use std::cell::Cell;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};

/// One value, wherever it is.
const VALUE: usize = 32;
/// The text of a string lies elsewhere.
const TEXT: usize = 16;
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
        while list.next_element_seed(self)?.is_some() {}
        Ok(())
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
}
