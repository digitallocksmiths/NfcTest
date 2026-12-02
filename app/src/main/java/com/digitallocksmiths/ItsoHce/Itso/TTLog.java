package com.digitallocksmiths.ItsoHce.Itso;

// An ITSO TT log record (named TTLog, not Log, to keep it apart from android.util.Log).
// For now it only holds the raw bytes; decoding comes later.
public class TTLog {

    private final byte[] baLog;

    public TTLog(byte[] baLog) {
        this.baLog = baLog;
    }

    public byte[] getRaw()          { return baLog; }
}
