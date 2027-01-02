use std::collections::BTreeMap;

use subc_control::CatalogEntry;
use subc_protocol::manifest::ProviderRole;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PhoneAudience {
    Phone,
    Simulator,
    App,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PhoneOperationSurface {
    Management,
    Tool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhoneOperation {
    pub audiences: PhoneAudiences,
    pub title: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhoneAudiences(u8);

impl PhoneAudiences {
    pub fn contains(&self, audience: &PhoneAudience) -> bool {
        self.0 & (1 << *audience as u8) != 0
    }

    pub(super) fn insert(&mut self, audience: PhoneAudience) {
        self.0 |= 1 << audience as u8;
    }

    pub(super) fn include(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub(super) fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl Extend<PhoneAudience> for PhoneAudiences {
    fn extend<T: IntoIterator<Item = PhoneAudience>>(&mut self, iter: T) {
        for audience in iter {
            self.insert(audience);
        }
    }
}

impl FromIterator<PhoneAudience> for PhoneAudiences {
    fn from_iter<T: IntoIterator<Item = PhoneAudience>>(iter: T) -> Self {
        let mut audiences = Self::default();
        audiences.extend(iter);
        audiences
    }
}

impl<const N: usize> From<[PhoneAudience; N]> for PhoneAudiences {
    fn from(audiences: [PhoneAudience; N]) -> Self {
        audiences.into_iter().collect()
    }
}

pub type PhoneOperations = BTreeMap<(PhoneOperationSurface, String), PhoneOperation>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModulePhoneDeclaration {
    pub operations: PhoneOperations,
    pub module_name: String,
    pub(crate) management_descriptions: BTreeMap<String, String>,
    pub incarnation: Option<String>,
    pub spawn: Option<u64>,
    pub effective_digest: Option<String>,
    pub(crate) unread: bool,
}

impl ModulePhoneDeclaration {
    pub(super) fn for_entry(entry: &CatalogEntry, operations: PhoneOperations) -> Self {
        Self::with_descriptions(entry, operations, management_descriptions(entry))
    }

    pub(super) fn with_descriptions(
        entry: &CatalogEntry,
        operations: PhoneOperations,
        descriptions: Vec<(&str, &str)>,
    ) -> Self {
        Self {
            operations,
            module_name: entry
                .display_name
                .clone()
                .unwrap_or_else(|| entry.module_id.clone()),
            management_descriptions: descriptions
                .into_iter()
                .map(|(name, description)| (name.to_owned(), description.to_owned()))
                .collect(),
            incarnation: entry.incarnation.clone(),
            spawn: entry.spawn,
            effective_digest: entry.effective_declarations_digest.clone(),
            unread: false,
        }
    }

    pub(super) fn matches_entry(
        &self,
        entry: &CatalogEntry,
        descriptions: &[(&str, &str)],
    ) -> bool {
        self.module_name
            == entry
                .display_name
                .as_ref()
                .unwrap_or(&entry.module_id)
                .as_str()
            && self.incarnation == entry.incarnation
            && self.spawn == entry.spawn
            && self.effective_digest == entry.effective_declarations_digest
            && self
                .management_descriptions
                .iter()
                .map(|(name, desc)| (name.as_str(), desc.as_str()))
                .eq(descriptions.iter().copied())
    }
}

pub(super) fn management_descriptions(entry: &CatalogEntry) -> Vec<(&str, &str)> {
    let mut descriptions: Vec<_> = entry
        .roles
        .iter()
        .filter_map(|role| match role {
            ProviderRole::ManagementSurface { operations, .. } => Some(operations),
            _ => None,
        })
        .flatten()
        .filter_map(|op| Some((op.name.as_str(), op.description.as_deref()?)))
        .collect();
    descriptions.sort_by_key(|&(name, _)| name);
    descriptions.dedup_by(|later, first| {
        if later.0 == first.0 {
            first.1 = later.1;
            true
        } else {
            false
        }
    });
    descriptions
}
