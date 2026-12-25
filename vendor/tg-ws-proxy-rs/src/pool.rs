//! Предварительно подогретый пул соединений WebSocket.
//!
//! Поддержание небольшого пула простаивающих подключений WebSocket к каждому контроллеру домена
//! Telegram устраняет задержку рукопожатия TLS + WebSocket на критическом пути нового клиентского
//! подключения (типичная экономия: 100–400 мс).
//!
//! Пул управляется `(dc_id, is_media)`. Задачи фонового пополнения выполняются после каждого
//! обращения к пулу, чтобы сегмент оставался на соединениях `pool_size`.
//!
//! Уровни Cloudflare объединены в одну структуру, но имеют гораздо более ограниченный бюджет — см.
//! [`CF_POOL_MAX`]. Они имеют большее значение, чем прямой пул: клиент, который обращается к
//! Telegram через Cloudflare, платит *два* рукопожатия (на периферию Cloudflare, а затем на
//! собственное соединение Cloudflare) перед перемещением первого байта, и Telegram открывает новое
//! соединение для каждой передачи мультимедиа, поэтому в заблокированной сети стоимость снижается
//! при каждой загрузке.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::Mutex as StdMutex;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tracing::{debug, warn};

use futures_util::{FutureExt, StreamExt, stream};

use crate::config::{Config, UpstreamTier};
use crate::outbound::OutboundConnector;
use crate::runtime::Runtime;
use crate::ws_client::{
    CfDialOpts, TgWsStream, connect_cf_proxy_record, connect_cf_worker,
    connect_ws_for_dc_with_outbound, media_tag,
};

/// Неактивные соединения Cloudflare сохраняются согласно `(tier, dc, is_media)`.
///
/// Один, независимо от `--pool-size`. Каждый из них поддерживает открытое соединение с чужой
/// учетной записью — запрос Worker на его ежедневную квоту бесплатного плана или сокет на том
/// `--cf-domain`, который его обслуживал, что в случае `--default-domains` является зоной,
/// управляемой сообществом. Пул предназначен для покрытия *следующего* соединения, а не пакета.
/// Upstream остановился на том же числе для своего пула Worker в версии 1.9.1.
const CF_POOL_MAX: usize = 1;

/// Держите задержку при запуске и пополнении лимитированной, не превращая большой `--pool-size` в
/// такой же большой пакет рукопожатий TCP/TLS.
const POOL_CONNECT_CONCURRENCY: usize = 2;
const WARMUP_BUCKET_CONCURRENCY: usize = 2;
/// Через какое время после истечения срока действия подключений будет обновлено теплое ведро.
const RENEW_AFTER_EXPIRY: Duration = Duration::from_secs(1);

/// К какому уровню Cloudflare принадлежит пуловое соединение. Объединены отдельно, поскольку они не
/// являются взаимозаменяемыми на дальнем конце: Worker — это необработанный туннель TCP,
/// `--cf-domain` выходит на собственную конечную точку WebSocket Telegram.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CfTier {
    Worker,
    Proxy,
}

impl CfTier {
    fn label(self) -> &'static str {
        match self {
            Self::Worker => "CF Worker",
            Self::Proxy => "CF proxy",
        }
    }
}

struct PoolEntry {
    ws: TgWsStream,
    created: Instant,
}

/// Соединение Cloudflare в пуле, помеченное доменом, через который оно было открыто, поэтому пул
/// попадает в журналы как новое соединение.
struct CfEntry {
    ws: TgWsStream,
    created: Instant,
    domain: String,
    /// Полный порядок предпочтений прозрачного маршрута при создании запасного маршрута.
    proxy_order: Option<Arc<[String]>>,
    /// Хранится рядом с соединением, поэтому достаточно взять его из пула, чтобы описать его
    /// замену.
    dst: String,
    skip_tls_verify: bool,
    connect_timeout: Duration,
    /// `--cf-disable-tls`, оставлен для замены циферблата.
    disable_tls: bool,
}

/// Все, что нужно фоновому пополнению Cloudflare для повторного открытия одного соединения.
pub struct CfTarget {
    pub tier: CfTier,
    pub dc: u32,
    pub is_media: bool,
    /// IP-адрес Telegram DC, к которому Worker открывает свой туннель TCP. Не используется
    /// [`CfTier::Proxy`], который достигает DC через собственную маршрутизацию Cloudflare.
    pub dst: String,
    /// Точное имя хоста, по которому набирается запасной: собственное имя работника или расширенная
    /// запись `kws{N}` уровня прокси.
    pub domain: String,
    pub skip_tls_verify: bool,
    pub connect_timeout: Duration,
    /// `--cf-disable-tls`: повторно открыть запасной файл поверх открытого текста `ws://` :80.
    pub disable_tls: bool,
}

impl CfTarget {
    fn key(&self) -> CfKey {
        (self.tier, self.dc, self.is_media)
    }
}

type CfKey = (CfTier, u32, bool);
type PoolKey = (u32, bool);

#[derive(Default)]
struct Bucket {
    entries: Vec<PoolEntry>,
    // При попадании во время набора номера можно увидеть другой маршрут IPv6 к тому же контроллеру
    // домена. Сохраняйте только последний запрос, включая право вето во время восстановления.
    refill: Option<DirectTarget>,
}

#[derive(Clone)]
struct DirectTarget {
    ip: String,
    skip_tls: bool,
}

type Reservations<K> = Arc<StdMutex<HashSet<K>>>;

pub struct WsPool {
    pool_size: usize,
    /// Максимальный возраст пулового соединения. Соединения старше этого срока отбрасываются при
    /// следующем использовании, а не передаются клиенту.
    max_age: Duration,
    runtime: Arc<Runtime>,
    idle: Mutex<HashMap<PoolKey, Bucket>>,
    cf_idle: Mutex<HashMap<CfKey, Vec<CfEntry>>>,
    cf_refilling: Reservations<CfKey>,
    /// Треки, ведра которых (dc, is_media) в настоящее время пополняются в полете. Предотвращает
    /// наплыв одновременных задач пополнения, когда множество клиентов прибывают одновременно,
    /// резервируя корзину перед созданием задачи пополнения.
    ///
    /// Использует стандартный (не асинхронный) мьютекс, поскольку критический раздел крошечный
    /// (одна вставка/удаление HashSet) и никогда не удерживает блокировку в точке ожидания, что
    /// обеспечивает простую защиту очистки на основе удаления.
    refilling: Reservations<PoolKey>,
    auto_renew: bool,
    renewing: Reservations<PoolKey>,
    #[cfg(test)]
    refill_task_spawns: AtomicUsize,
    #[cfg(test)]
    cf_refill_task_spawns: AtomicUsize,
    #[cfg(test)]
    renewal_spawns: AtomicUsize,
}

/// Зарезервируйте перед созданием, чтобы при завершении работы также были освобождены задачи,
/// которые никогда не опрашивались.
struct RefillGuard<K: Eq + Hash> {
    set: Reservations<K>,
    key: K,
}

impl<K: Eq + Hash + Copy> RefillGuard<K> {
    fn reserve(set: &Reservations<K>, key: K) -> Option<Self> {
        set.lock().unwrap().insert(key).then(|| Self {
            set: Arc::clone(set),
            key,
        })
    }
}

impl<K: Eq + Hash> Drop for RefillGuard<K> {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.key);
    }
}

impl WsPool {
    pub fn new(pool_size: usize, max_age: Duration) -> Self {
        Self::with_runtime(
            pool_size,
            max_age,
            Arc::new(Runtime::new(OutboundConnector::direct())),
        )
    }

    pub fn with_runtime(pool_size: usize, max_age: Duration, runtime: Arc<Runtime>) -> Self {
        Self {
            pool_size,
            max_age,
            runtime,
            idle: Mutex::new(HashMap::new()),
            cf_idle: Mutex::new(HashMap::new()),
            cf_refilling: Reservations::default(),
            refilling: Reservations::default(),
            auto_renew: false,
            renewing: Reservations::default(),
            #[cfg(test)]
            refill_task_spawns: AtomicUsize::new(0),
            #[cfg(test)]
            cf_refill_task_spawns: AtomicUsize::new(0),
            #[cfg(test)]
            renewal_spawns: AtomicUsize::new(0),
        }
    }

    /// Обновляйте теплые ведра по таймеру (`--pool-auto-renew`); выключен по умолчанию.
    pub(crate) fn with_auto_renew(mut self, enabled: bool) -> Self {
        self.auto_renew = enabled;
        self
    }

    pub(crate) fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    /// Возвращайте запасные дескрипторы в ОС после сбоя принятия с помощью EMFILE. Активные мосты
    /// владеют своими сокетами отдельно от этих простаивающих корзин.
    pub(crate) async fn discard_idle(&self) {
        self.idle.lock().await.clear();
        self.cf_idle.lock().await.clear();
    }

    /// Берите предварительно подогретую пачку из бассейна, если она есть и свежую.
    ///
    /// Возвращает `Some(ws)` при попадании в пул, `None`, если сегмент пуст или все записи
    /// устарели. Планирует фоновое пополнение в любом случае. `allow_refill` — это вердикт
    /// звонящего о том, стоит ли вообще набирать номер `target_ip` в фоновом режиме.
    /// Предварительное соединение с адресом, у которого в данный момент истекает тайм-аут, требует
    /// тайм-аута соединения для каждого слота в пуле и никогда не может быть успешным, поэтому
    /// уровень маршрутизации, владеющий этими знаниями, может наложить вето на него.
    pub async fn get(
        self: &Arc<Self>,
        dc: u32,
        is_media: bool,
        target_ip: &str,
        skip_tls_verify: bool,
        allow_refill: bool,
    ) -> Option<TgWsStream> {
        if self.pool_size == 0 {
            return None;
        }
        let now = Instant::now();
        let mut lock = self.idle.lock().await;
        let bucket = lock.entry((dc, is_media)).or_default();
        if !allow_refill {
            bucket.refill = None;
        } else if bucket
            .refill
            .as_ref()
            .is_none_or(|target| target.ip != target_ip || target.skip_tls != skip_tls_verify)
        {
            bucket.refill = Some(DirectTarget {
                ip: target_ip.to_owned(),
                skip_tls: skip_tls_verify,
            });
        }

        // Слив осуществляется сзади (LIFO), чтобы в первую очередь использовались самые свежие
        // соединения.
        while let Some(mut entry) = bucket.entries.pop() {
            if now.saturating_duration_since(entry.created) > self.max_age {
                // Запись устарела; уроните его (закрытие происходит при падении через вольфрамит).
                continue;
            }

            // Неблокирующая проверка работоспособности: если сервер уже закрыл WebSocket (получил
            // TCP FIN), `next()` разрешается немедленно с `None` или ошибкой. Любое сообщение,
            // поступающее по незадействованному предварительно подогретому соединению (закрытие,
            // ошибка или непредвиденные данные), рассматривается как признак того, что соединение
            // находится в недопустимом состоянии и должно быть отброшено.
            if entry.ws.next().now_or_never().is_some() {
                debug!(
                    "pool: discarding stale DC{}{} connection",
                    dc,
                    media_tag(is_media)
                );
                continue;
            }

            let remaining = bucket.entries.len();
            drop(lock);

            debug!(
                "pool hit DC{}{} ({} left)",
                dc,
                media_tag(is_media),
                remaining
            );

            // Запланируйте фоновую задачу, чтобы пополнить корзину.
            if allow_refill {
                self.schedule_refill((dc, is_media));
            }

            return Some(entry.ws);
        }

        // Ведро пусто (или полностью устаревшее).
        drop(lock);

        if allow_refill {
            self.schedule_refill((dc, is_media));
        }

        None
    }

    /// Возьмите предварительно открытое соединение Cloudflare, если оно простаивает и свежо.
    ///
    /// Возвращает соединение и домен, через который оно проходит. Экономия на промахе — путь
    /// маршрутизации достигает этого места до того, как узнает, какой домен он в конечном итоге
    /// будет использовать, поэтому ничего не создается, пока не появится что-то, что можно открыть
    /// повторно.
    pub async fn cf_get(
        self: &Arc<Self>,
        tier: CfTier,
        dc: u32,
        is_media: bool,
    ) -> Option<(TgWsStream, String)> {
        self.cf_get_for_order(tier, dc, is_media, None).await
    }

    pub(crate) async fn cf_get_for_order(
        self: &Arc<Self>,
        tier: CfTier,
        dc: u32,
        is_media: bool,
        proxy_order: Option<&[String]>,
    ) -> Option<(TgWsStream, String)> {
        let now = Instant::now();
        let mut lock = self.cf_idle.lock().await;
        let bucket = lock.get_mut(&(tier, dc, is_media))?;

        while let Some(mut entry) = bucket.pop() {
            if proxy_order.is_some_and(|order| entry.proxy_order.as_deref() != Some(order)) {
                continue;
            }
            if now.saturating_duration_since(entry.created) > self.max_age
                || entry.ws.next().now_or_never().is_some()
            {
                debug!(
                    "{} pool: discarding stale DC{}{} connection",
                    tier.label(),
                    dc,
                    media_tag(is_media)
                );
                continue;
            }

            drop(lock);
            self.cf_prefetch_for_order(
                CfTarget {
                    tier,
                    dc,
                    is_media,
                    dst: entry.dst,
                    domain: entry.domain.clone(),
                    skip_tls_verify: entry.skip_tls_verify,
                    connect_timeout: entry.connect_timeout,
                    disable_tls: entry.disable_tls,
                },
                entry.proxy_order,
            );

            return Some((entry.ws, entry.domain));
        }

        None
    }

    /// Начните открывать одно запасное соединение Cloudflare в фоновом режиме.
    ///
    /// Намеренно разорвано только соединение, которое только что работало, поэтому мертвый Worker
    /// (или сеть, которая вообще не может связаться с Cloudflare) не дозванивается снова за спиной
    /// пользователя при каждом клиентском соединении.
    pub fn cf_prefetch(self: &Arc<Self>, target: CfTarget) {
        self.cf_prefetch_for_order(target, None);
    }

    pub(crate) fn cf_prefetch_for_order(
        self: &Arc<Self>,
        target: CfTarget,
        proxy_order: Option<Arc<[String]>>,
    ) {
        if self.pool_size == 0 {
            return;
        }

        let Some(guard) = RefillGuard::reserve(&self.cf_refilling, target.key()) else {
            return;
        };

        let pool = Arc::clone(self);
        #[cfg(test)]
        self.cf_refill_task_spawns.fetch_add(1, Ordering::Relaxed);

        tokio::spawn(async move {
            pool.cf_refill_reserved(guard, target, proxy_order).await;
        });
    }

    pub(crate) async fn warmup_and_renew(self: &Arc<Self>, config: &Config) {
        self.warmup(config).await;
        if self.auto_renew {
            for (&key, bucket) in self.idle.lock().await.iter() {
                self.renew_from_bucket(key, bucket);
            }
        }
    }

    /// Прогрейте пул для всех настроенных контроллеров домена без планирования таймеров.
    pub async fn warmup(&self, config: &Config) {
        let dc_redirects = self.runtime.direct_dc_redirects(config);
        let skip_tls = config.skip_tls_verify;
        let pool_size = self.pool_size;

        // Класс, закрепленный за пределами уровня ws, никогда не извлекает данные из своего
        // сегмента пула, поэтому предварительное прогревание позволяет ему только выбрать путь,
        // который не будет использовать ни один клиент.
        let pinned_off_ws = |is_media: bool| {
            config
                .forced_upstreams(is_media)
                .is_some_and(|tiers| !tiers.contains(&UpstreamTier::Ws))
        };
        let (skip_non_media, skip_media) = (pinned_off_ws(false), pinned_off_ws(true));

        let jobs = dc_redirects.into_iter().flat_map(|(dc, ip)| {
            [false, true].into_iter().filter_map(move |is_media| {
                let skip = if is_media { skip_media } else { skip_non_media };
                (!skip).then(|| (dc, ip.clone(), is_media))
            })
        });
        let mut batches = stream::iter(jobs)
            .map(|(dc, ip, is_media)| async move {
                let connections = self
                    .connect_batch(&ip, dc, is_media, skip_tls, pool_size)
                    .await;
                (dc, ip, is_media, connections)
            })
            .buffer_unordered(WARMUP_BUCKET_CONCURRENCY);

        while let Some((dc, ip, is_media, new_conns)) = batches.next().await {
            if new_conns.is_empty() {
                continue;
            }
            let mut lock = self.idle.lock().await;
            // Никогда не перезаписывайте маршрут или вето при попадании во время разминки.
            let bucket = &mut lock
                .entry((dc, is_media))
                .or_insert_with(|| Bucket {
                    refill: self.auto_renew.then_some(DirectTarget { ip, skip_tls }),
                    ..Bucket::default()
                })
                .entries;

            // Запрос на переднем плане может завершить пополнение этого сегмента, пока ожидаются
            // вызовы запуска.
            let room = pool_size.saturating_sub(bucket.len());
            for ws in new_conns.into_iter().take(room) {
                bucket.push(PoolEntry {
                    ws,
                    created: Instant::now(),
                });
            }
        }

        debug!("WS pool warmup complete");
    }

    // ── Внутреннее ────────────────────────────────────────────────────────

    fn schedule_refill(self: &Arc<Self>, key: PoolKey) {
        let Some(guard) = RefillGuard::reserve(&self.refilling, key) else {
            return;
        };

        let pool = Arc::clone(self);
        #[cfg(test)]
        self.refill_task_spawns.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            pool.refill_reserved(guard).await;
        });
    }

    fn renew_from_bucket(self: &Arc<Self>, key: PoolKey, bucket: &Bucket) {
        if self.auto_renew
            && bucket.refill.is_some()
            && let Some(oldest) = bucket.entries.first()
            && let Some(at) = oldest
                .created
                .checked_add(self.max_age)
                .and_then(|expiry| expiry.checked_add(RENEW_AFTER_EXPIRY))
        {
            self.schedule_renewal_at(key, at);
        }
    }

    // Один таймер на ведро. Замена всегда более новая, поэтому старый таймер может проснуться
    // раньше, и в этом случае даже для полного ведра потребуется новый таймер. Не оставляйте ни
    // пул, ни возможно устаревший маршрут активным во время сна.
    fn schedule_renewal_at(self: &Arc<Self>, key: PoolKey, at: Instant) {
        if !self.auto_renew || self.pool_size == 0 {
            return;
        }
        let Some(guard) = RefillGuard::reserve(&self.renewing, key) else {
            return;
        };
        let pool: Weak<Self> = Arc::downgrade(self);
        #[cfg(test)]
        self.renewal_spawns.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await;
            drop(guard);
            if let Some(pool) = pool.upgrade() {
                pool.schedule_refill(key);
            }
        });
    }

    async fn refill_reserved(self: &Arc<Self>, guard: RefillGuard<PoolKey>) {
        let key = guard.key;
        let (dc, is_media) = key;
        let mut idle = self.idle.lock().await;
        // Срок действия снимка истекает один раз. При использовании короткого max_age погоня за
        // соединениями, срок действия которых истекает во время набора номера, может сделать один
        // цикл обновления вечным.
        if self.auto_renew
            && let Some(bucket) = idle.get_mut(&key)
        {
            let now = Instant::now();
            bucket
                .entries
                .retain(|entry| now.saturating_duration_since(entry.created) <= self.max_age);
        }
        while let Some(bucket) = idle.get_mut(&key) {
            let needed = self.pool_size.saturating_sub(bucket.entries.len());
            if needed == 0 {
                break;
            }
            let target = if self.auto_renew {
                bucket.refill.clone()
            } else {
                bucket.refill.take()
            };
            let Some(target) = target else {
                break;
            };
            // Возможно, у другого контроллера домена, использующего этот адрес, истекло время
            // ожидания после get().
            if !crate::proxy::direct_refill_allowed(&target.ip) {
                break;
            }
            drop(idle);

            let new_conns = self
                .connect_batch(&target.ip, dc, is_media, target.skip_tls, needed)
                .await;
            let failed = new_conns.len() < needed;
            idle = self.idle.lock().await;
            // Восстановление EMFILE могло удалить корзину во время набора номера.
            let Some(bucket) = idle.get_mut(&key) else {
                break;
            };
            let room = self.pool_size.saturating_sub(bucket.entries.len());
            for ws in new_conns.into_iter().take(room) {
                bucket.entries.push(PoolEntry {
                    ws,
                    created: Instant::now(),
                });
            }
            debug!(
                "pool refilled DC{}{}: {} ready",
                dc,
                media_tag(is_media),
                bucket.entries.len()
            );
            // Никогда не повторяйте неудавшуюся партию в фоновом режиме.
            if failed {
                break;
            }
        }
        // Отпустите резервирование до того, как другое попадание сможет снять блокировку простоя.
        drop(guard);
        if self.auto_renew
            && let Some(bucket) = idle.get(&key)
        {
            self.renew_from_bucket(key, bucket);
        }
    }

    async fn cf_refill_reserved(
        &self,
        guard: RefillGuard<CfKey>,
        target: CfTarget,
        proxy_order: Option<Arc<[String]>>,
    ) {
        let key = guard.key;
        let budget = CF_POOL_MAX.min(self.pool_size);
        let idle = self.cf_idle.lock().await;
        if idle.get(&key).map_or(0, Vec::len) >= budget {
            drop(guard);
            return;
        }
        drop(idle);

        let Some(ws) = self.cf_connect_one(&target).await else {
            return;
        };

        let mut lock = self.cf_idle.lock().await;
        let bucket = lock.entry(key).or_default();

        // Ведро могло быть наполнено во время полета этого соединения; сброс излишка здесь
        // немедленно закрывает его ФД.
        if bucket.len() < budget {
            debug!(
                "{} pool refilled DC{}{} via {}",
                target.tier.label(),
                target.dc,
                media_tag(target.is_media),
                target.domain
            );
            bucket.push(CfEntry {
                ws,
                created: Instant::now(),
                domain: target.domain,
                proxy_order,
                dst: target.dst,
                skip_tls_verify: target.skip_tls_verify,
                connect_timeout: target.connect_timeout,
                disable_tls: target.disable_tls,
            });
        }
        drop(guard);
    }

    /// Повторно откройте одно соединение уровня `target` через домен, который последним обслуживал
    /// этот DC.
    ///
    /// Уровень прокси-сервера набирается с использованием одного домена, а не всего списка
    /// `--cf-domain`; его запись `kwsN` по-прежнему получает ту же вторую попытку, что и для
    /// встроенного пути.
    async fn cf_connect_one(&self, target: &CfTarget) -> Option<TgWsStream> {
        match target.tier {
            CfTier::Worker => {
                connect_cf_worker(
                    &target.domain,
                    &target.dst,
                    target.dc,
                    target.is_media,
                    target.skip_tls_verify,
                    target.connect_timeout,
                    self.runtime.outbound(),
                    CfDialOpts {
                        cf_ips: self.runtime.cf_ips(),
                        disable_tls: target.disable_tls,
                        fail_cooldown: self.runtime.cf_fail_cooldown(),
                    },
                    Some(&self.runtime.worker_quotas),
                )
                .await
            }
            CfTier::Proxy => connect_cf_proxy_record(
                &target.domain,
                target.skip_tls_verify,
                target.connect_timeout,
                self.runtime.outbound(),
                CfDialOpts {
                    cf_ips: self.runtime.cf_ips(),
                    disable_tls: target.disable_tls,
                    fail_cooldown: self.runtime.cf_fail_cooldown(),
                },
                self.runtime.cf_http_fallback,
            )
            .await
            .into_stream(),
        }
    }

    async fn connect_batch(
        &self,
        ip: &str,
        dc: u32,
        is_media: bool,
        skip_tls: bool,
        count: usize,
    ) -> Vec<TgWsStream> {
        let mut results = Vec::new();
        // Ограничьте время ожидания заполнения пула, чтобы избежать слишком длительной блокировки.
        let timeout = Duration::from_secs(8);
        // Прогрейте пул, когда установлен --fronting-domain: объединенное соединение, набранное с
        // настоящим SNI, приведет к утечке его в сеть, от которой оператор попросил скрыть его (#
        // 111).
        let fronting_domain = self.runtime.fronting_domain();

        let mut attempts = stream::iter(0..count)
            .map(|_| {
                connect_ws_for_dc_with_outbound(
                    ip,
                    dc,
                    is_media,
                    skip_tls,
                    timeout,
                    self.runtime.outbound(),
                    fronting_domain,
                )
            })
            .buffer_unordered(POOL_CONNECT_CONCURRENCY);

        while let Some(attempt) = attempts.next().await {
            match attempt.ws {
                Some(ws) => results.push(ws),
                None => {
                    warn!(
                        "pool: failed to pre-connect DC{}{}",
                        dc,
                        media_tag(is_media)
                    );

                    break;
                }
            }
        }
        results
    }
}

#[cfg(test)]
mod tests;
