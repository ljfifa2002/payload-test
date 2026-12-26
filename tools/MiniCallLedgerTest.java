package com.pecker.payload;

import static com.pecker.payload.MiniCallLedger.Decision.*;
import com.pecker.payload.MiniCallLedger.Observation;

public class MiniCallLedgerTest {
    static Observation privacy(long t) { return new Observation("getPrivacySetting", t, "record"); }
    public static void main(String[] args) {
        MiniCallLedger a = new MiniCallLedger();
        Observation early = privacy(1020);
        assert a.bridge(early) == HOLD;
        assert a.entry("one", 1, privacy(1000)) == MERGED;
        assert !a.expire(early);
        assert a.entry("one", 1, privacy(1000)) == REPEAT;
        assert a.entry("one", 2, privacy(1000)) == SEND;
        assert a.entry("one", 3, privacy(1000)) == SEND;
        assert a.bridge(privacy(1100)) == MERGED;
        assert a.bridge(privacy(1100)) == MERGED;
        Observation extra = privacy(1100);
        assert a.bridge(extra) == HOLD;
        assert a.expire(extra);
        assert !a.expire(extra);
        assert a.entry("two", 1, privacy(2000)) == SEND;
        assert a.bridge(new Observation("getDeviceInfo",2000,"")) == HOLD;
        assert a.bridge(privacy(1999)) == HOLD;
        assert a.bridge(privacy(2501)) == HOLD;
        assert new MiniCallLedger().bridge(privacy(2010)) == HOLD;
        assert a.bridge(privacy(2050)) == MERGED;
        System.out.println("PASS: both orders, repeated deliveries, same-ms queries, unmatched fallback, runtime/API separation, lag bounds.");
    }
}
