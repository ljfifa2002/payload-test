package com.pecker.payload;

import java.util.ArrayDeque;
import java.util.BitSet;
import java.util.HashMap;
import java.util.Map;

/** One ledger per verified JS runtime. Bridge dispatch has no call ID.
 * Use each candidate at most once, and keep unmatched native observations. */
final class MiniCallLedger {
    static final int WAIT_MS = 1500;
    private static final int MAX_PENDING = 256;
    private static final int MAX_LAG_MS = 500;

    static final class Observation {
        final String api, line;
        final long time;
        Observation(String api, long time, String line) {
            this.api = api;
            this.time = time;
            this.line = line;
        }
    }

    private final Map<String, BitSet> seen = new HashMap<>();
    private final Map<String,Long> seenAt=new HashMap<>();

    // The caller rejects events older than 30 seconds first. Forget only
    // contexts whose immutable event timestamps are already outside that window.
    synchronized void pruneBefore(long cutoff){
        java.util.Iterator<Map.Entry<String,Long>> it=seenAt.entrySet().iterator();
        while(it.hasNext()){Map.Entry<String,Long> e=it.next();if(e.getValue()<cutoff){seen.remove(e.getKey());it.remove();}}
    }
    private final ArrayDeque<Observation> entries = new ArrayDeque<>();
    private final ArrayDeque<Observation> bridges = new ArrayDeque<>();

    private Observation match(Observation incoming, boolean js) {
        ArrayDeque<Observation> opposite = js ? bridges : entries;
        Observation best = null;
        long shortest = Long.MAX_VALUE;
        for (Observation other : opposite) {
            if (!incoming.api.equals(other.api)) continue;
            long lag = js ? other.time - incoming.time : incoming.time - other.time;
            if (lag >= 0 && lag <= MAX_LAG_MS && lag < shortest) {
                best = other;
                shortest = lag;
            }
        }
        if (best != null) opposite.remove(best);
        return best;
    }

    enum Decision { SEND, REPEAT, MERGED, HOLD }

    synchronized Decision entry(String context, int id, Observation entry) {
        if (id < 1 || id > 2000) return Decision.REPEAT;
        BitSet ids = seen.get(context);
        if (ids == null) {
            if (seen.size() >= 32) return Decision.REPEAT;
            ids = new BitSet();
            seen.put(context, ids);
        }
        if (ids.get(id)) return Decision.REPEAT;
        ids.set(id);
        seenAt.put(context,Math.max(entry.time,seenAt.getOrDefault(context,Long.MIN_VALUE)));
        if (match(entry, true) != null) return Decision.MERGED;
        if (entries.size() >= MAX_PENDING) entries.removeFirst();
        entries.addLast(entry);
        return Decision.SEND;
    }

    synchronized Decision bridge(Observation bridge) {
        if (match(bridge, false) != null) return Decision.MERGED;
        if (bridges.size() >= MAX_PENDING) return Decision.SEND;
        bridges.addLast(bridge);
        return Decision.HOLD;
    }

    synchronized boolean expire(Observation bridge) {
        return bridges.remove(bridge);
    }
}
