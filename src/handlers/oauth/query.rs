use std::collections::HashSet;

pub struct QueryParams(Vec<(String, String)>);

impl QueryParams {
    pub fn parse(query: &str) -> Option<Self> {
        let pairs: Vec<(String, String)> = serde_urlencoded::from_str(query).ok()?;
        has_unique_names(&pairs).then_some(QueryParams(pairs))
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

fn has_unique_names(pairs: &[(String, String)]) -> bool {
    let mut seen = HashSet::new();
    pairs.iter().all(|(name, _)| seen.insert(name.as_str()))
}
