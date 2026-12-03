package com.digitallocksmiths.ItsoHce.Itso;

import java.util.Arrays;

public class Shell {

    private byte[] baShell;

    public Shell(byte[] baShell) {
        this.baShell = baShell;
    }

    // Bit offsets, most significant bit first:
    //   LEN(6) BITMAP(6) FMTREV(4) ISRN(72: IIN 24, OID 16, ISSN+CHD 32) FVC(8) KSC(8) KVC(8) DATE(16) B(8) S(8) E(8) SCTL(8)
    public short  getLength()         { return (short)(Helpers.Bits(baShell,   0,  6) << 2); }     // the 6-bit field read in place, as before: masked, not shifted down
    public byte   getBitmap()         { return (byte)  Helpers.Bits(baShell,   6,  6); }
    public byte   getFormatRevision() { return (byte)  Helpers.Bits(baShell,  12,  4); }
    public byte[] getIsrn()           { return Arrays.copyOfRange(baShell, 2, 2+9); }
    public byte[] getIin()            { return Arrays.copyOfRange(baShell, 2, 2+3); }
    public byte[] getOid()            { return Arrays.copyOfRange(baShell, 5, 5+2); }
    public byte[] getIssnChd()        { return Arrays.copyOfRange(baShell, 7, 7+4); }
    public byte   getFvc()            { return (byte)  Helpers.Bits(baShell,  88,  8); }
    public byte   getKsc()            { return (byte)  Helpers.Bits(baShell,  96,  8); }
    public byte   getKvc()            { return (byte)  Helpers.Bits(baShell, 104,  8); }
    public short  getDate()           { return (short) Helpers.Bits(baShell, 112, 16); }
    public byte   getB()              { return (byte)  Helpers.Bits(baShell, 128,  8); }
    public byte   getS()              { return (byte)  Helpers.Bits(baShell, 136,  8); }
    public byte   getE()              { return (byte)  Helpers.Bits(baShell, 144,  8); }
    public byte   getSctl()           { return (byte)  Helpers.Bits(baShell, 152,  8); }
    // ignoring padding and MCRN!
    public short  getSecrec()         { return (short) Helpers.Bits(baShell, (getLength() - 2) * 8, 16); }    // the last 2 bytes of the shell

}
