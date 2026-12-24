import pathlib
import sys

SRC = pathlib.Path("crates/velmora-bridge")
BREAKS = {
    "gate-takes-charge-early": (
        "src/gate.rs",
        """        self.record
            .seized
            .get(&p.part_name())
            .is_some_and(|n| *n >= p.count(0..p.max_conns))
""",
        """        let _ = p;
        true
""",
    ),
    "gates-overcount-a-pool": (
        "src/gate.rs",
        "        let low = total - max.min(total);\n",
        "        let low = 0;\n",
    ),
    "single-sync-loses-the-count": (
        "src/pg/batch.rs",
        """            } else {
                reply.rows_affected
            }),
""",
        """            } else {
                0
            }),
""",
    ),
    "single-sync-hides-the-error-class": (
        "src/pg/batch.rs",
        "    let class = error::classify(code, constraint);\n",
        "    let _ = constraint;\n    let class = error::statement_failed();\n",
    ),
    "none-time-each-statement": (
        "tests/pg_transport_diff.rs",
        """                let (pipelined, single_sync) = pg.compare_transports(&stmts, collect_rows).await;
""",
        """                let started = std::time::Instant::now();
                let (pipelined, single_sync) = pg.compare_transports(&stmts, collect_rows).await;
                println!(
                    "TIMING {:.3} {:?} {variant} | {}",
                    started.elapsed().as_secs_f64(),
                    std::thread::current().id(),
                    sql.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(150).collect::<String>()
                );
""",
    ),
}

name, old, new = BREAKS[sys.argv[1]]
path = SRC / name
text = path.read_text()
if text.count(old) != 1:
    sys.exit(f"{name}: the text to break is there {text.count(old)} times")
path.write_text(text.replace(old, new))
