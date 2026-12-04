use crate::common::{parse_address, NodeInfo, NodeTransport};

use std::time::Duration;

use log::warn;
use rusqlite::{params, Connection};

const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const CURRENT_DB_VERSION: i32 = 5;

pub const NODE_SELECT_COLUMNS: &str = "address, last_tried, last_seen, user_agent, services, \
    starting_height, protocol_version, try_count, reliability_2h, reliability_8h, \
    reliability_1d, reliability_1w, reliability_1m";

pub fn open_db_connection(path: &str) -> Connection {
    let conn = Connection::open(path).unwrap();
    configure_connection(&conn);
    conn
}

fn configure_connection(conn: &Connection) {
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT).unwrap();
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        ",
    )
    .unwrap();
}

pub fn node_info_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Option<NodeInfo>> {
    let address: String = r.get(0)?;
    Ok(NodeInfo::construct(
        address,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        u64::from_be_bytes(r.get(4)?),
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
    )
    .ok())
}

fn schema_version(conn: &Connection) -> i32 {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

fn has_column(conn: &Connection, column: &str) -> bool {
    conn.prepare("PRAGMA table_info('nodes')")
        .unwrap()
        .query_map([], |row| row.get::<usize, String>(1))
        .unwrap()
        .filter_map(Result::ok)
        .any(|name| name == column)
}

fn transport_sql_value(address: &str) -> i64 {
    NodeTransport::from_address(address)
        .unwrap_or(NodeTransport::Direct)
        .as_sql()
}

fn backfill_node_transports(conn: &mut Connection) {
    let tx = conn.transaction().unwrap();
    let addresses = {
        let mut select_nodes = tx.prepare("SELECT address FROM nodes").unwrap();
        select_nodes
            .query_map([], |row| row.get::<usize, String>(0))
            .unwrap()
            .filter_map(Result::ok)
            .collect::<Vec<_>>()
    };

    let mut update_transport = tx
        .prepare("UPDATE nodes SET transport = ? WHERE address = ?")
        .unwrap();
    for address in addresses {
        update_transport
            .execute(params![transport_sql_value(&address), address])
            .unwrap();
    }
    drop(update_transport);
    tx.commit().unwrap();
}

pub fn initialize_database(conn: &mut Connection, seednodes: &[String]) {
    conn.execute(
        "CREATE TABLE if NOT EXISTS 'nodes' (
            address TEXT PRIMARY KEY,
            last_tried INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            user_agent TEXT NOT NULL,
            services BLOB NOT NULL,
            starting_height INTEGER NOT NULL,
            protocol_version INTEGER NOT NULL,
            try_count INTEGER NOT NULL,
            reliability_2h REAL NOT NULL,
            reliability_8h REAL NOT NULL,
            reliability_1d REAL NOT NULL,
            reliability_1w REAL NOT NULL,
            reliability_1m REAL NOT NULL,
            transport INTEGER NOT NULL DEFAULT 0,
            last_announced INTEGER NOT NULL DEFAULT 0,
            next_crawl INTEGER NOT NULL DEFAULT 0,
            crawl_bucket INTEGER NOT NULL DEFAULT 0
        )",
        [],
    )
    .unwrap();

    let current_schema = schema_version(conn);
    let mut needs_transport_backfill = current_schema < 2;
    if !has_column(conn, "transport") {
        conn.execute(
            "ALTER TABLE nodes ADD COLUMN transport INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .unwrap();
        needs_transport_backfill = true;
    }
    if !has_column(conn, "last_announced") {
        conn.execute(
            "ALTER TABLE nodes ADD COLUMN last_announced INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .unwrap();
    }
    let mut needs_schedule_backfill = current_schema < 4;
    let needs_seen_bucket_fix = current_schema < 5;
    if !has_column(conn, "next_crawl") {
        conn.execute(
            "ALTER TABLE nodes ADD COLUMN next_crawl INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .unwrap();
        needs_schedule_backfill = true;
    }
    if !has_column(conn, "crawl_bucket") {
        conn.execute(
            "ALTER TABLE nodes ADD COLUMN crawl_bucket INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .unwrap();
        needs_schedule_backfill = true;
    }

    let mut new_node_stmt = conn
        .prepare(
            "INSERT OR IGNORE INTO nodes (
                address, last_tried, last_seen, user_agent, services, starting_height,
                protocol_version, try_count, reliability_2h, reliability_8h,
                reliability_1d, reliability_1w, reliability_1m, transport,
                last_announced, next_crawl, crawl_bucket
            ) VALUES(?, 0, 0, '', ?, 0, 0, 0, 0.0, 0.0, 0.0, 0.0, 0.0, ?, 0, 0, 0)",
        )
        .unwrap();
    for seednode in seednodes {
        new_node_stmt
            .execute(params![
                seednode,
                0_u64.to_be_bytes(),
                transport_sql_value(seednode)
            ])
            .unwrap();
    }
    drop(new_node_stmt);

    let invalid_nodes = {
        let mut select_nodes = conn.prepare("SELECT address FROM nodes").unwrap();
        let node_iter = select_nodes
            .query_map([], |row| Ok(row.get::<usize, String>(0).unwrap()))
            .unwrap();
        node_iter
            .filter_map(|node| {
                let addr = node.ok()?;
                if parse_address(&addr).is_err() {
                    Some(addr)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
    };

    let mut del_stmt = conn.prepare("DELETE FROM nodes WHERE address = ?").unwrap();
    for addr in invalid_nodes {
        warn!("Deleting invalid node {}", addr);
        del_stmt.execute(params![addr]).unwrap();
    }
    drop(del_stmt);

    if needs_transport_backfill {
        backfill_node_transports(conn);
    }
    if needs_schedule_backfill {
        conn.execute(
            "UPDATE nodes SET
                crawl_bucket = CASE
                    WHEN last_seen > 0 THEN 1
                    WHEN try_count = 0 OR last_announced > last_tried THEN 0
                    ELSE 2
                END,
                next_crawl = CASE
                    WHEN try_count = 0 THEN 0
                    WHEN last_seen > 0 THEN last_tried + 600
                    ELSE last_tried + MIN(
                        604800,
                        600 * (1 << MIN(MAX(try_count - 1, 0), 10))
                    )
                END",
            [],
        )
        .unwrap();
    } else if needs_seen_bucket_fix {
        conn.execute(
            "UPDATE nodes SET crawl_bucket = 1 WHERE last_seen > 0 AND crawl_bucket != 1",
            [],
        )
        .unwrap();
    }

    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_nodes_transport_bucket_next_crawl_address
         ON nodes(transport, crawl_bucket, next_crawl, address)",
        [],
    )
    .unwrap();
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_nodes_next_crawl ON nodes(next_crawl)",
        [],
    )
    .unwrap();
    conn.execute("DROP INDEX IF EXISTS idx_nodes_last_tried", [])
        .unwrap();
    conn.execute(
        "DROP INDEX IF EXISTS idx_nodes_transport_last_tried_address",
        [],
    )
    .unwrap();
    conn.execute("DROP INDEX IF EXISTS idx_nodes_last_tried_address", [])
        .unwrap();
    conn.pragma_update(None, "user_version", CURRENT_DB_VERSION)
        .unwrap();
}

#[cfg(test)]
mod tests {
    use super::initialize_database;
    use rusqlite::Connection;

    #[test]
    fn initialize_database_migrates_schedule_columns_and_indexes() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute(
            "CREATE TABLE nodes (
                address TEXT PRIMARY KEY,
                last_tried INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                user_agent TEXT NOT NULL,
                services BLOB NOT NULL,
                starting_height INTEGER NOT NULL,
                protocol_version INTEGER NOT NULL,
                try_count INTEGER NOT NULL,
                reliability_2h REAL NOT NULL,
                reliability_8h REAL NOT NULL,
                reliability_1d REAL NOT NULL,
                reliability_1w REAL NOT NULL,
                reliability_1m REAL NOT NULL
            )",
            [],
        )
        .unwrap();
        for address in [
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion:8333",
            // All-zero public key, with a valid v3 checksum.
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaam2dqd.onion:8333",
        ] {
            conn.execute(
                "INSERT INTO nodes VALUES(
                    ?, 100, 0, '', x'0000000000000000', 0, 0, 3,
                    0.0, 0.0, 0.0, 0.0, 0.0
                )",
                [address],
            )
            .unwrap();
        }
        conn.execute(
            "CREATE INDEX idx_nodes_last_tried_address ON nodes(last_tried, address)",
            [],
        )
        .unwrap();
        initialize_database(
            &mut conn,
            &["not-an-address".to_string(), "1.1.1.1:8333".to_string()],
        );

        let node_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM nodes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(node_count, 2);

        let column_names = conn
            .prepare("PRAGMA table_info('nodes')")
            .unwrap()
            .query_map([], |row| row.get::<usize, String>(1))
            .unwrap()
            .filter_map(Result::ok)
            .collect::<Vec<_>>();
        assert!(column_names.contains(&"transport".to_string()));
        assert!(column_names.contains(&"last_announced".to_string()));
        assert!(column_names.contains(&"next_crawl".to_string()));
        assert!(column_names.contains(&"crawl_bucket".to_string()));

        let onion_transport: i64 = conn
            .query_row(
                "SELECT transport FROM nodes WHERE address = ?",
                ["duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion:8333"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(onion_transport, 1);

        let announcement_times = conn
            .prepare("SELECT last_announced FROM nodes ORDER BY address")
            .unwrap()
            .query_map([], |row| row.get::<usize, u64>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(announcement_times, vec![0, 0]);

        let (next_crawl, crawl_bucket): (u64, i64) = conn
            .query_row(
                "SELECT next_crawl, crawl_bucket FROM nodes WHERE address LIKE '%.onion:%'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(next_crawl, 2_500);
        assert_eq!(crawl_bucket, 2);

        let index_names = conn
            .prepare("PRAGMA index_list('nodes')")
            .unwrap()
            .query_map([], |row| row.get::<usize, String>(1))
            .unwrap()
            .filter_map(Result::ok)
            .collect::<Vec<_>>();
        assert!(index_names.contains(&"idx_nodes_transport_bucket_next_crawl_address".to_string()));
        assert!(index_names.contains(&"idx_nodes_next_crawl".to_string()));
        assert!(!index_names.contains(&"idx_nodes_last_tried".to_string()));
        assert!(!index_names.contains(&"idx_nodes_transport_last_tried_address".to_string()));
        assert!(!index_names.contains(&"idx_nodes_last_tried_address".to_string()));

        let schema_version: i32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(schema_version, 5);
    }

    #[test]
    fn initialize_database_moves_seen_nodes_out_of_fresh_bucket() {
        let mut conn = Connection::open_in_memory().unwrap();
        initialize_database(&mut conn, &[]);
        conn.execute(
            "INSERT INTO nodes (
                address, last_tried, last_seen, user_agent, services, starting_height,
                protocol_version, try_count, reliability_2h, reliability_8h,
                reliability_1d, reliability_1w, reliability_1m, transport,
                last_announced, next_crawl, crawl_bucket
            ) VALUES('8.8.8.8:8333', 100, 100, '', x'0000000000000000', 0, 0, 5,
                     0.0, 0.0, 0.0, 0.0, 0.0, 0, 200, 700, 0)",
            [],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 4).unwrap();

        initialize_database(&mut conn, &[]);

        let crawl_bucket: i64 = conn
            .query_row(
                "SELECT crawl_bucket FROM nodes WHERE address = '8.8.8.8:8333'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(crawl_bucket, 1);
    }

    #[test]
    fn initialize_database_prunes_nonzero_i2p_ports() {
        let mut conn = Connection::open_in_memory().unwrap();
        let host = "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p";
        initialize_database(&mut conn, &[format!("{host}:0"), format!("{host}:8333")]);

        let addrs = conn
            .prepare("SELECT address FROM nodes ORDER BY address")
            .unwrap()
            .query_map([], |row| row.get::<usize, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(addrs, vec![format!("{host}:0")]);
    }
}
