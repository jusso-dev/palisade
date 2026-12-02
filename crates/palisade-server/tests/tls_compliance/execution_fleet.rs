//! Opt-in qualification of execution prevalence through both production listeners.
use super::*;
use software_meter::{ingest, sequence_from, stamp, summary};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

const HOSTS: u32 = 1_000;
const FILES_PER_HOST: u32 = 100;
const FILES_PER_APP: u32 = 1_000;
const FILES: u32 = HOSTS * FILES_PER_HOST;
const D: i64 = MICROS_PER_DAY;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Launch {
    at: i64,
    file: u32,
    user: u32,
}

// One entry per actual launch. All assertions use these entries, independent
// of envelope counts, journal sequence numbers, ACKs and stored projections.
fn launches(host: u32, now: i64) -> Vec<Launch> {
    let mut rows = Vec::new();
    let ages = [
        30 * D + 1,
        30 * D,
        30 * D - 1,
        7 * D + 1,
        7 * D,
        7 * D - 1,
        D + 1,
        D,
        D - 1,
        2,
        1,
        0,
    ];
    for slot in 0..=FILES_PER_HOST {
        // Every host also runs file zero. Hosts and users overlap across
        // hashes in the application reports and across the two group scopes.
        let file = if slot == FILES_PER_HOST {
            0
        } else {
            host * FILES_PER_HOST + slot
        };
        let age = ages[((host + slot) as usize) % ages.len()];
        let launch = Launch {
            at: now - age,
            file,
            user: (host + slot) % 17,
        };
        rows.extend(std::iter::repeat_n(
            launch,
            (1 + (host + slot) % 5) as usize,
        ));
    }
    // Force multiple retained records on the same device/hash/day on opposite
    // sides of both rolling cuts. The report clock is one microsecond past midnight.
    if host == 0 {
        for age in [30 * D, 30 * D - 1, 7 * D, 7 * D - 1] {
            rows.push(Launch {
                at: now - age,
                file: 0,
                user: 18,
            });
        }
    }
    rows.sort_unstable();
    rows
}

fn summaries(rows: &[Launch], tenant: TenantId, host: HostId, ordinal: u32) -> Vec<Value> {
    let mut events = Vec::new();
    for simultaneous in rows.chunk_by(|a, b| a == b) {
        let run = simultaneous[0];
        let mut event = summary(tenant, host, simultaneous.len() as u64, run.at, run.at);
        event["file"]["hashes"] = json!({"sha256":format!("{:064x}",run.file)});
        event["user"] = json!({"sid":format!("S-1-5-21-{}",run.user)});
        events.push(event);
    }
    sequence_from(&mut events, 100_000 + u128::from(ordinal) * 1000);
    events
}

// Operator-assigned application memberships are fixture inputs.
async fn applications(db: &Database, tenant: TenantId) {
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    let ids: Vec<_> = (0..FILES / FILES_PER_APP)
        .map(|n| uid(id(1000 + u128::from(n))))
        .collect();
    sqlx::query(
        "INSERT INTO palisade.application (tenant_id,id,name,source,confidence)
        SELECT $1,id,id::text,'manual',100 FROM unnest($2::uuid[]) id",
    )
    .bind(uid(tenant.0))
    .bind(&ids)
    .execute(tx.conn())
    .await
    .unwrap();
    sqlx::query("INSERT INTO palisade.application_member (tenant_id,application_id,sha256,role,confidence)
        SELECT $1,id,decode(lpad(to_hex((app-1)*$3+file),64,'0'),'hex'),'exe',100
        FROM unnest($2::uuid[]) WITH ORDINALITY AS a(id,app) CROSS JOIN generate_series(0,$3::int-1) file")
        .bind(uid(tenant.0)).bind(&ids).bind(i32::try_from(FILES_PER_APP).unwrap()).execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
}

// Two certificate leaves with different products share a PCA. Each leaf
// covers one complete application, so the same launch ledger checks both.
async fn upload_publishers(tls: &Arc<ClientConfig>, agent: u16) {
    for start in (0..2 * FILES_PER_APP).step_by(100) {
        let (leaf, product) = publisher(start / FILES_PER_APP);
        let batch: Vec<_> = (start..start + 100)
            .map(|file| prevalence::identity(&format!("{file:064x}"), &leaf, product, None, true))
            .collect();
        let ack = live_readiness::post_agent(
            tls,
            agent,
            "/v1/repo/identities",
            json!({"identities":batch}),
        )
        .await;
        assert_eq!(ack["stored"], 100);
    }
}

fn publisher(app: u32) -> (String, &'static str) {
    if app == 0 {
        ("aa".repeat(32), "Editor")
    } else {
        ("bb".repeat(32), "Viewer")
    }
}

#[derive(Default)]
struct Expected {
    first: BTreeMap<HostId, i64>,
    last: BTreeMap<HostId, i64>,
    users: BTreeSet<u32>,
    files: BTreeSet<u32>,
    runs7: u64,
    runs30: u64,
}

impl Expected {
    fn record(&mut self, host: HostId, run: Launch, now: i64) {
        self.first
            .entry(host)
            .and_modify(|at| *at = (*at).min(run.at))
            .or_insert(run.at);
        self.last
            .entry(host)
            .and_modify(|at| *at = (*at).max(run.at))
            .or_insert(run.at);
        self.users.insert(run.user);
        self.files.insert(run.file);
        self.runs7 += u64::from(run.at > now - 7 * D);
        self.runs30 += u64::from(run.at > now - 30 * D);
    }

    fn check(&self, response: HttpResponse, now: i64, scoped: bool) {
        assert_eq!(response.status, 200, "{}", response.body);
        let r = response.json();
        let first = self.first.values().min().copied().map(stamp);
        let first_devices: BTreeMap<_, _> = self
            .first
            .iter()
            .map(|(host, at)| (host.0.to_string(), stamp(*at)))
            .collect();
        assert_eq!(r["as_of"], json!(stamp(now)));
        assert_eq!(r["first_seen"], json!(first));
        assert_eq!(
            r["first_seen_tenant"],
            json!(if scoped { None } else { first })
        );
        assert_eq!(r["first_seen_device"], json!(first_devices));
        assert_eq!(
            r["last_seen"],
            json!(self.last.values().max().copied().map(stamp))
        );
        assert_eq!(r["user_count"], self.users.len());
        assert_eq!(r["device_count_executed_all"], self.last.len());
        for days in [1, 7, 30] {
            assert_eq!(
                r[format!("device_count_executed_{days}d")],
                self.last
                    .values()
                    .filter(|&&at| at > now - days * D)
                    .count()
            );
        }
        assert_eq!(r["execution_count_7d"], self.runs7);
        assert_eq!(r["execution_count_30d"], self.runs30);
        assert_eq!(r["device_count_present"], 0);
        if r.get("target").is_some() {
            assert_eq!(r["distinct_files"], self.files.len());
        }
    }
}

// Check every durable hash/device row, including hashes outside the HTTP sample.
struct FileHistory {
    first: i64,
    last: i64,
    users: BTreeSet<u32>,
    days: BTreeMap<i64, i64>,
}

impl FileHistory {
    fn record(ledger: &mut BTreeMap<(String, Uuid), Self>, device: HostId, run: Launch) {
        let row = ledger
            .entry((format!("{:064x}", run.file), uid(device.0)))
            .or_insert_with(|| Self {
                first: run.at,
                last: run.at,
                users: BTreeSet::new(),
                days: BTreeMap::new(),
            });
        row.first = row.first.min(run.at);
        row.last = row.last.max(run.at);
        row.users.insert(run.user);
        *row.days.entry(run.at.div_euclid(D)).or_default() += 1;
    }
}

async fn check_history(
    db: &Database,
    tenant: TenantId,
    mut ledger: BTreeMap<(String, Uuid), FileHistory>,
) {
    let mut tx = db
        .tenant_snapshot(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    let days = sqlx::query_as::<_, (String, Uuid, i64, i64)>(
        "SELECT encode(sha256,'hex'),device_id,day_number,runs::bigint
         FROM palisade.file_execution_day WHERE tenant_id=$1",
    )
    .bind(uid(tenant.0))
    .fetch_all(tx.conn())
    .await
    .unwrap();
    assert_eq!(days.len(), 101_000);
    for (hash, device, day, count) in days {
        assert_eq!(
            ledger.get_mut(&(hash, device)).unwrap().days.remove(&day),
            Some(count)
        );
    }
    let observed = sqlx::query_as::<_, (String,Uuid,i64,i64,i64,i64)>(
        "SELECT encode(m.sha256,'hex'),m.device_id,m.first_micros,m.last_micros,m.last_run,count(u.user_hash)
         FROM palisade.file_metric_device m LEFT JOIN palisade.file_metric_user u
         USING (tenant_id,sha256,device_id,period) WHERE m.tenant_id=$1
         GROUP BY m.tenant_id,m.sha256,m.device_id,m.period"
    ).bind(uid(tenant.0)).fetch_all(tx.conn()).await.unwrap();
    for (hash, device, first, last, last_run, users) in observed {
        let row = ledger.remove(&(hash, device)).unwrap();
        assert_eq!((first, last, last_run), (row.first, row.last, row.last));
        assert_eq!(usize::try_from(users).unwrap(), row.users.len());
        assert!(row.days.is_empty());
    }
    assert!(ledger.is_empty());
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and 1,000 software-key enrolments"]
async fn production_execution_prevalence_at_scale() {
    let started = Instant::now();
    let f = pg_fixture::Fixture::new("exec_fleet")
        .await
        .expect("set PALISADE_TEST_DATABASE_ADMIN_URL for the scale qualification");
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let now = SystemClock.now().unix_micros().div_euclid(D) * D + 1;
    let start = now - 32 * D;
    let clock = Arc::new(MutableClock::new(stamp(start)));
    let (keys, path) = write_ceremony_fixture(
        "execution-fleet",
        clock.now(),
        "asd-strict",
        "cert_days = 90",
        admin,
        agent,
    );
    let (tenant, home, sibling, foreign, away) =
        (keys.tenant, keys.group, id(35), TenantId(id(36)), id(37));
    for (t, g, name) in [(tenant, home, "fleet"), (foreign, away, "foreign")] {
        pg_fixture::seed(&f, pg_fixture::id(1), uid(t.0), uid(g), name).await;
    }
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'Sibling')")
        .bind(uid(tenant.0))
        .bind(uid(sibling))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    applications(&db, tenant).await;

    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let mut clients = Vec::new();
    let foreign_grant = token(&stack, foreign, "enrol:write".into());
    for host in 0..=HOSTS {
        // Signed request and server agree on time. Ten enrolments per virtual
        // minute from one loopback source, under the production source limit.
        *clock.0.lock().unwrap() = stamp(start + i64::from(host / 10) * 60_000_000);
        let (grant, group) = if host == HOSTS {
            (&foreign_grant, away)
        } else {
            (
                &keys.operator_token,
                if host % 2 == 0 { home } else { sibling },
            )
        };
        clients.push(
            enroll_at(
                &keys,
                admin,
                grant,
                group,
                host,
                Some("x86_64"),
                clock.now(),
            )
            .await,
        );
    }
    eprintln!(
        "Enrolled {} devices in {:?}",
        clients.len(),
        started.elapsed()
    );
    *clock.0.lock().unwrap() = stamp(now);
    let mut history = BTreeMap::new();
    let mut apps = BTreeMap::<(u32, Option<Uuid7>), Expected>::new();
    let mut sample_files = BTreeMap::<(u32, Option<Uuid7>), Expected>::new();
    let mut pca = BTreeMap::<Option<Uuid7>, Expected>::new();
    let mut launches_total = 0;
    let mut envelopes = 0;
    let mut replay = Vec::new();
    for host in 0..HOSTS {
        let (device, tls) = &clients[host as usize];
        let rows = launches(host, now);
        launches_total += rows.len();
        let events = summaries(&rows, tenant, *device, host);
        envelopes += events.len();
        let (older, newer) = events.split_at(events.len() / 2);
        ingest(tls, agent, newer, newer.len()).await;
        ingest(tls, agent, older, older.len()).await;
        ingest(tls, agent, &events, 0).await;
        if host == 0 {
            replay = events;
        }
        for run in rows {
            FileHistory::record(&mut history, *device, run);
            for scope in [None, Some(if host % 2 == 0 { home } else { sibling })] {
                apps.entry((run.file / FILES_PER_APP, scope))
                    .or_default()
                    .record(*device, run, now);
                if run.file < 12 {
                    sample_files
                        .entry((run.file, scope))
                        .or_default()
                        .record(*device, run, now);
                }
                if run.file < 2 * FILES_PER_APP {
                    pca.entry(scope).or_default().record(*device, run, now);
                }
            }
        }
    }
    assert_eq!(
        (launches_total, envelopes, history.len()),
        (303_004, 101_004, 100_999)
    );
    upload_publishers(&clients[0].1, agent).await;
    let (foreign_device, ftls) = &clients[HOSTS as usize];
    let control = Launch {
        at: now,
        file: 0,
        user: 444,
    };
    let controls = vec![control; 97];
    ingest(
        ftls,
        agent,
        &summaries(&controls, foreign, *foreign_device, HOSTS),
        1,
    )
    .await;
    eprintln!(
        "{launches_total} launches, {envelopes} summaries delivered twice in {:?}",
        started.elapsed()
    );
    running.shutdown().await;
    drop(stack);
    db.close().await;

    let db = Database::connect_runtime(&f.settings).unwrap();
    let (running, stack, _) = start_with_db(&path, clock, Some(&db)).await;
    ingest(&clients[0].1, agent, &replay, 0).await;
    check_history(&db, tenant, history).await;

    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let grants: BTreeMap<_, _> = [home, sibling]
        .into_iter()
        .map(|g| {
            (
                Some(g),
                token(&stack, tenant, format!("analytics:group_read:{g}")),
            )
        })
        .chain([(None, all)])
        .collect();
    let target = json!({"by":"file","sha256":format!("{:064x}",0)});
    let read = async |scope, grant: &str, target: &Value| {
        prevalence::read(&keys, admin, scope, Some(grant), target).await
    };
    let other = token(&stack, foreign, "analytics:tenant_read".into());
    let mut outside = Expected::default();
    for run in controls {
        outside.record(*foreign_device, run, now);
    }
    outside.check(read(None, &other, &target).await, now, false);
    assert_eq!(read(Some(home), &other, &target).await.status, 404);
    assert_eq!(
        read(Some(sibling), &grants[&Some(home)], &target)
            .await
            .status,
        403
    );
    assert_eq!(read(None, &grants[&Some(home)], &target).await.status, 403);
    for ((file, scope), expected) in sample_files {
        let target = json!({"by":"file","sha256":format!("{file:064x}")});
        expected.check(
            read(scope, &grants[&scope], &target).await,
            now,
            scope.is_some(),
        );
    }
    let issuer = json!({"by":"publisher","certificate":"pca","tbs_sha256":"cc".repeat(32)});
    for (scope, expected) in pca {
        expected.check(
            read(scope, &grants[&scope], &issuer).await,
            now,
            scope.is_some(),
        );
    }
    assert_eq!(apps.len(), 3 * (FILES / FILES_PER_APP) as usize);
    for ((app, scope), expected) in apps {
        if app < 2 {
            let (leaf, product) = publisher(app);
            let signer = json!({"by":"publisher","certificate":"leaf","tbs_sha256":leaf});
            let mut product_target = issuer.clone();
            product_target["product"] = json!(product);
            for target in [signer, product_target] {
                expected.check(
                    read(scope, &grants[&scope], &target).await,
                    now,
                    scope.is_some(),
                );
            }
        }
        let target = json!({"by":"application","id":id(1000+u128::from(app))});
        expected.check(
            read(scope, &grants[&scope], &target).await,
            now,
            scope.is_some(),
        );
    }
    eprintln!(
        "{HOSTS} fleet devices, {FILES} hashes, all daily rows and application scopes exact in {:?}",
        started.elapsed()
    );
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
