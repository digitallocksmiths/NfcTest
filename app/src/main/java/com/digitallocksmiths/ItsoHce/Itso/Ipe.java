package com.digitallocksmiths.ItsoHce.Itso;

// An ITSO IPE. For now it only holds the raw bytes; decoding comes later.
public class Ipe {

    private final byte[] baIpe;

    public Ipe(byte[] baIpe) {
        this.baIpe = baIpe;
    }

    public byte[] getRaw()          { return baIpe; }
}
