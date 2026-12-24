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
        "        let low = 0u32;\n",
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
    "pipeline-hides-a-timeout": (
        "src/pg/error.rs",
        """        classify(db.code().code(), db.constraint())
    })
""",
        """        match db.code().code() {
            "57014" => statement_failed(),
            code => classify(code, db.constraint()),
        }
    })
""",
    ),
    "none-gate-internals": (
        "src/gate.rs",
        """        self.record
            .seized
            .get(&p.part_name())
            .is_some_and(|n| *n >= p.count(0..p.max_conns))
""",
        """        let all = p.count(0..p.max_conns);
        match self.record.seized.get(&p.part_name()) {
            Some(seized) => all <= *seized,
            None => false,
        }
""",
        """            for n in q.slots() {
                let place = at.saturating_add(n);
                all += u32::from(place >= low);
                for_jobs += u32::from(place >= low && place < job_end);
            }
""",
        """            let (first, end) = (low.saturating_sub(at), job_end.saturating_sub(at));
            let mine: Vec<u32> = q.slots().filter(|n| *n >= first).collect();
            all += mine.len() as u32;
            for_jobs += mine.iter().filter(|n| **n < end).count() as u32;
""",
    ),
    "none-single-sync-internals": (
        "src/pg/batch.rs",
        """    "SET LOCAL lock_timeout = '2s'",
    "SET LOCAL statement_timeout = '20s'",
""",
        """    "SET LOCAL statement_timeout = '20s'",
    "SET LOCAL lock_timeout = '2s'",
""",
        """    replies.truncate(prelude + n);
    Ok(replies
        .drain(prelude..)
        .zip(prepared)
        .map(|(reply, p)| Reply {
            rows: reply.rows,
            changed: Some(if p.statement.select {
                0
            } else {
                reply.rows_affected
            }),
            tag: Some(reply.tag),
        })
        .collect())
""",
        """    replies.pop();
    let mut own = Vec::with_capacity(n);
    for (reply, p) in replies.split_off(prelude).into_iter().zip(prepared) {
        let changed = match p.statement.select {
            true => 0,
            false => reply.rows_affected,
        };
        own.push(Reply {
            rows: reply.rows,
            changed: Some(changed),
            tag: Some(reply.tag),
        });
    }
    Ok(own)
""",
    ),
}

name, *edits = BREAKS[sys.argv[1]]
path = SRC / name
text = path.read_text()
for old, new in zip(edits[::2], edits[1::2], strict=True):
    if text.count(old) != 1:
        sys.exit(f"{name}: the text to change is there {text.count(old)} times")
    text = text.replace(old, new)
path.write_text(text)
