package com.digitallocksmiths.ItsoHce.Itso;

// An ITSO value record. For now it only holds the raw bytes; decoding comes later.
public class ValueRecord {

    public static final int iSIZE = 15;                                                             // every value record (TYP 24 too, since Corrigendum 1 to 2.1.4)

    private final byte[] baValueRecord;

    public ValueRecord(byte[] baValueRecord) {
        this.baValueRecord = baValueRecord;
    }

    public byte[] getRaw()          { return baValueRecord; }
}
