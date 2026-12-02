package com.digitallocksmiths.ItsoHce.Itso;

// An ITSO value record. For now it only holds the raw bytes; decoding comes later.
public class ValueRecord {

    private final byte[] baValueRecord;

    public ValueRecord(byte[] baValueRecord) {
        this.baValueRecord = baValueRecord;
    }

    public byte[] getRaw()          { return baValueRecord; }
}
