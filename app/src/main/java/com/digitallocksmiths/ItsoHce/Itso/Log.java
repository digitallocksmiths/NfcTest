package com.digitallocksmiths.ItsoHce.Itso;

// An ITSO log record. For now it only holds the raw bytes; decoding comes later.
public class Log {

    private final byte[] baLog;

    public Log(byte[] baLog) {
        this.baLog = baLog;
    }

    public byte[] getRaw()          { return baLog; }
}
