use crate::ports::{Catalog, PermitClass};
use crate::types::{ProviderConfig, ProviderFault, ProviderLoad, Result, UnixMs};

pub(crate) struct Pool<'a> {
    providers: &'a [ProviderConfig],
    load: Vec<ProviderLoad>,
    now: UnixMs,
}

impl<'a> Pool<'a> {
    pub(crate) async fn load<C: Catalog>(
        catalog: &C,
        providers: &'a [ProviderConfig],
        now: UnixMs,
    ) -> Result<Pool<'a>> {
        let load = catalog.provider_load(now).await?;
        Ok(Pool::new(providers, load, now))
    }

    pub(crate) fn new(
        providers: &'a [ProviderConfig],
        load: Vec<ProviderLoad>,
        now: UnixMs,
    ) -> Pool<'a> {
        Pool {
            providers,
            load,
            now,
        }
    }

    fn state(&self, id: &str) -> Option<&ProviderLoad> {
        self.load.iter().find(|l| l.provider_id == id)
    }

    fn held(&self, id: &str) -> u32 {
        self.state(id).map_or(0, |l| l.held)
    }

    fn cooling(&self, p: &ProviderConfig) -> bool {
        self.state(&p.id)
            .is_some_and(|l| l.cooldown_until > self.now)
    }

    pub(crate) fn healthy(&self, p: &ProviderConfig) -> bool {
        self.state(&p.id).is_none_or(ProviderLoad::healthy)
    }

    fn free(&self, p: &ProviderConfig, class: PermitClass) -> u32 {
        let (holders, jobs) = self
            .state(&p.id)
            .map_or((0, 0), |l| (l.holders, l.background_holders));
        let no_address = p.max_ips.is_some_and(|max| holders >= max)
            || (class == PermitClass::Background
                && p.background_ips().is_some_and(|max| jobs >= max));
        if no_address {
            return 0;
        }
        let own = p.max_conns.saturating_sub(self.held(&p.id));
        match (&p.pool, p.pool_max_conns) {
            (Some(pool), Some(max)) => {
                let held: u32 = self
                    .providers
                    .iter()
                    .filter(|q| q.pool.as_ref() == Some(pool))
                    .map(|q| self.held(&q.id))
                    .sum();
                own.min(max.saturating_sub(held))
            }
            _ => own,
        }
    }

    pub(crate) fn idle_and_healthy(&self, candidates: &[&ProviderConfig]) -> bool {
        let enabled = || candidates.iter().filter(|p| p.enabled);
        enabled().all(|p| self.healthy(p))
            && enabled().any(|p| self.free(p, PermitClass::Background) > 0)
    }

    pub(crate) fn order<'c>(
        &self,
        candidates: Vec<&'c ProviderConfig>,
        class: PermitClass,
    ) -> Vec<&'c ProviderConfig> {
        let mut usable: Vec<&ProviderConfig> = candidates
            .into_iter()
            .filter(|p| p.enabled && !self.cooling(p))
            .collect();
        usable.sort_by_key(|p| {
            let uses = self.state(&p.id).map_or(0, |l| l.uses);
            (p.priority, core::cmp::Reverse(self.free(p, class)), uses)
        });
        usable
    }

    pub(crate) fn cooling_until(&self, candidates: &[&ProviderConfig]) -> Option<UnixMs> {
        candidates
            .iter()
            .filter(|p| p.enabled && self.cooling(p))
            .filter_map(|p| self.state(&p.id).map(|l| l.cooldown_until))
            .min()
    }

    pub(crate) fn soonest_cooling<'c>(
        &self,
        candidates: &[&'c ProviderConfig],
    ) -> Option<&'c ProviderConfig> {
        candidates
            .iter()
            .copied()
            .filter(|p| p.enabled && self.cooling(p))
            .filter(|p| self.fault(p) != Some(ProviderFault::LoginRefused))
            .min_by_key(|p| self.state(&p.id).map(|l| l.cooldown_until))
    }

    pub(crate) fn refusing<'c>(&self, candidates: &[&'c ProviderConfig]) -> Vec<&'c str> {
        candidates
            .iter()
            .filter(|p| self.fault(p).is_some_and(ProviderFault::is_refusal))
            .map(|p| p.id.as_str())
            .collect()
    }

    fn fault(&self, p: &ProviderConfig) -> Option<ProviderFault> {
        self.state(&p.id).and_then(|l| l.fault)
    }
}
