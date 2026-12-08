use yaml_rust2::{
    Yaml, YamlLoader,
    parser::{Event, EventReceiver, Parser},
};

#[derive(Default)]
struct Strict {
    rejected: bool,
    depth: usize,
}

impl EventReceiver for Strict {
    fn on_event(&mut self, ev: Event) {
        match ev {
            Event::Alias(_) | Event::Scalar(_, _, 1.., _) | Event::Scalar(_, _, _, Some(_)) => {
                self.rejected = true
            }
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag) => {
                self.depth += 1;
                self.rejected |= anchor != 0 || tag.is_some() || self.depth > 24;
            }
            Event::SequenceEnd | Event::MappingEnd => self.depth = self.depth.saturating_sub(1),
            _ => {}
        }
    }
}

pub(crate) fn document(text: &str) -> Option<Yaml> {
    let mut strict = Strict::default();
    Parser::new_from_str(text).load(&mut strict, true).ok()?;
    if strict.rejected {
        return None;
    }
    let mut docs = YamlLoader::load_from_str(text).ok()?;
    (docs.len() == 1).then(|| docs.remove(0))
}
