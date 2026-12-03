package com.digitallocksmiths.ItsoHce.Itso;

import java.util.Arrays;

public class Directory {

    public  static final int iENTRY_SIZE  = 5;                                                      // one directory entry, for IPE 1..E
    private static final int iHEADER_SIZE = 2;                                                      // bytes before entry 1

    private final int    iE;
    private final int    iSctl;
    private              byte[] baDirectory;

    public Directory(Shell shell, byte[] baDirectory) {
        this.iE          = shell.getE();
        this.iSctl       = shell.getSctl();
        this.baDirectory = baDirectory;
    }

    public int getLength()          { return baDirectory.length; }
    public byte[] Get()             { return baDirectory; }
    public byte[] Set(byte[] baV)   { baDirectory = baV; return baDirectory; }

    public void Update(byte[] baV, int iOffset) {
        System.arraycopy(baV, iOffset, baDirectory, 0, baDirectory.length);
    }

    private static int EntryOffset(int i) {                                                         // where entry i (1..E) starts
        return iHEADER_SIZE + (i - 1) * iENTRY_SIZE;
    }

    public byte[] getEntry(int i) {
        int iOffset = EntryOffset(i);
        return Arrays.copyOfRange(baDirectory, iOffset, iOffset + iENTRY_SIZE);
    }

    public boolean HasVrg(int i) {
        return (baDirectory[EntryOffset(i) + 3] & 0x80) == 0x80;
    }

    public boolean E_Ext(int i) {
        return (baDirectory[EntryOffset(i)] & 0x80) == 0x80;
    }

    public short E_Oid(int i) {
        int iOffset = EntryOffset(i);
        return (short) (((((baDirectory[iOffset] & 0xFF) << 8) | (baDirectory[iOffset+1] & 0xFF)) >> 2) & 0x1FFF);
    }

    public boolean E_Empty(int i) {
        if (i < 1 || i > iE)                                                { return false; }
        int iOffset = EntryOffset(i);
        for (int j = 0; j < iENTRY_SIZE; j++) { if (baDirectory[iOffset + j] != 0x00) { return false;  } }   // An entry is considered valid if it is NOT all zeros
        return true;
    }

    // =============================================================================================

    // See ITSO TS 1000-2 "IPE Directory Entry"
    // The 5 bytes are one 40-bit string, most significant bit first:
    //   EF(1) OID(13) TYP(5) PTYP(5) VGP(1) IINL(1) EXP(14)
    public static boolean  getEipe_EF(byte[] baE)   { return         Helpers.Bits(baE,  0,  1) == 1; }
    public static short    getEipe_OID(byte[] baE)  { return (short) Helpers.Bits(baE,  1, 13); }
    public static byte     getEipe_TYP(byte[] baE)  { return (byte)  Helpers.Bits(baE, 14,  5); }
    public static byte     getEipe_PTYP(byte[] baE) { return (byte)  Helpers.Bits(baE, 19,  5); }
    public static boolean  getEipe_VGP(byte[] baE)  { return         Helpers.Bits(baE, 24,  1) == 1; }
    public static boolean  getEipe_IINL(byte[] baE) { return         Helpers.Bits(baE, 25,  1) == 1; }
    public static short    getEipe_EXP(byte[] baE)  { return (short) Helpers.Bits(baE, 26, 14); }



    // See ITSO TS 1000-2 "IPE Directory Entry"
    // The 5 bytes are one 40-bit string, most significant bit first:
    //   LPF(1) PTR(5) EEI(2) DTS(24) RO(2) PTLBM(6)
    public static boolean  getElog_LPF(byte[] baE)    { return  Helpers.Bits(baE,  0,  1) == 1; }
    public static byte     getElog_PTR(byte[] baE)    { return (byte) Helpers.Bits(baE,  1,  5); }
    public static byte     getElog_EEI(byte[] baE)    { return (byte) Helpers.Bits(baE,  6,  2); }
    public static int      getElog_DTS(byte[] baE)    { return        Helpers.Bits(baE,  8, 24); }
    public static byte     getElog_RO(byte[] baE)     { return (byte) Helpers.Bits(baE, 32,  2); }
    public static byte     getElog_PTLBM(byte[] baE)  { return (byte) Helpers.Bits(baE, 34,  6); }






}
