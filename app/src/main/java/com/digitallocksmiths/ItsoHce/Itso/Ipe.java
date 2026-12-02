package com.digitallocksmiths.ItsoHce.Itso;

// An ITSO IPE: its directory entry (Directory.iENTRY_SIZE bytes) and its body (as stored in its sector).
// For now it only holds the raw bytes; decoding comes later.
public class Ipe {

    public static final int iSEAL_SIZE = 16;                                                        // the seal that follows an IPE (or VRG) body

    private final byte[] baEntry;
    private final byte[] baBody;

    public Ipe(byte[] baEntry, byte[] baBody) {
        this.baEntry = baEntry;
        this.baBody  = baBody;
    }

    public byte[] getEntry()        { return baEntry; }
    public byte[] getBody()         { return baBody; }
}
