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

}
