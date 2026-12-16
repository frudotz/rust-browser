//! Which of the person's spaces agents may use, as Settings › Agents sets it.
//!
//! Each space is at one of three levels. A space with no level, which is
//! every space until the person chooses, is off limits: agents aren't even
//! told it exists. The levels are kept in `agent-access.json` in the profile,
//! by space id, apart from the spaces themselves, so nothing about a space
//! changes for someone who never turns agents on.

use std::{collections::HashMap, io, path::PathBuf};

use serde_json::{Map, Value};

const FILE: &str = "agent-access.json";
/// The schema this build writes. See `prefs::write_versioned`.
const VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Level {
    /// Agents aren't told the space exists.
    #[default]
    NoAccess,
    /// The person is asked the first time an agent wants to go in.
    Ask,
    /// Agents go in without asking, signed in as the person is there.
    Allowed,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoAccess => "none",
            Self::Ask => "ask",
            Self::Allowed => "allowed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "none" => Some(Self::NoAccess),
            "ask" => Some(Self::Ask),
            "allowed" => Some(Self::Allowed),
            _ => None,
        }
    }
}

/// Every space's level.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Access {
    levels: HashMap<u64, Level>,
}

impl Access {
    /// As saved, or every space off limits if nothing is.
    pub fn load() -> Self {
        let Some(path) = path() else {
            return Self::default();
        };
        Self::from_map(&crate::prefs::load_object(&path).into_map())
    }

    pub fn level(&self, space: u64) -> Level {
        self.levels.get(&space).copied().unwrap_or_default()
    }

    /// Sets a space's level and saves it. An error means it wasn't saved, so
    /// the level on disk, which is the one that counts, is as it was.
    pub fn set(&mut self, space: u64, level: Level) -> io::Result<()> {
        if level == Level::NoAccess {
            self.levels.remove(&space);
        } else {
            self.levels.insert(space, level);
        }
        self.save()
    }

    /// Forgets the levels of spaces that are gone.
    pub fn keep_only(&mut self, spaces: &[u64]) {
        let before = self.levels.len();
        self.levels.retain(|space, _| spaces.contains(space));
        if self.levels.len() != before {
            // Nobody asked for this, so there is nobody to tell. The levels
            // left on disk are of spaces that no longer exist.
            if let Err(error) = self.save() {
                log::warn!("could not save which spaces agents may use: {error}");
            }
        }
    }

    fn save(&self) -> io::Result<()> {
        let path = path()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "there is no profile folder"))?;
        crate::prefs::write_versioned(&path, self.to_map(), VERSION)
    }

    fn from_map(map: &Map<String, Value>) -> Self {
        let levels = map
            .get("spaces")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter_map(|(space, level)| {
                let space = space.parse().ok()?;
                let level = Level::parse(level.as_str()?)?;
                (level != Level::NoAccess).then_some((space, level))
            })
            .collect();
        Self { levels }
    }

    fn to_map(&self) -> Map<String, Value> {
        let spaces: Map<String, Value> = self
            .levels
            .iter()
            .map(|(space, level)| (space.to_string(), Value::from(level.as_str())))
            .collect();
        let mut map = Map::new();
        map.insert("spaces".into(), Value::Object(spaces));
        map
    }
}

fn path() -> Option<PathBuf> {
    Some(crate::prefs::profile_dir()?.join(FILE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_space_nobody_chose_for_is_off_limits() {
        assert_eq!(Access::default().level(42), Level::NoAccess);
    }

    #[test]
    fn levels_survive_saving() {
        let mut access = Access::default();
        access.levels.insert(1, Level::Ask);
        access.levels.insert(2, Level::Allowed);
        let again = Access::from_map(&access.to_map());
        assert_eq!(again, access);
        assert_eq!(again.level(2), Level::Allowed);
    }

    #[test]
    fn what_cant_be_read_is_off_limits() {
        let map = json!({ "spaces": {
            "1": "allowed",
            "two": "allowed",
            "3": "everything",
            "4": 7,
            "5": "none",
        }});
        let access = Access::from_map(map.as_object().unwrap());
        assert_eq!(access.level(1), Level::Allowed);
        assert_eq!(access.level(3), Level::NoAccess);
        assert_eq!(access.level(4), Level::NoAccess);
        assert_eq!(access.levels.len(), 1);
    }

    #[test]
    fn level_names_go_both_ways() {
        for level in [Level::NoAccess, Level::Ask, Level::Allowed] {
            assert_eq!(Level::parse(level.as_str()), Some(level));
        }
    }
}
