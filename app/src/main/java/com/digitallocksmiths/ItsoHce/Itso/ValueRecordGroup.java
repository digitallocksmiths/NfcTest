package com.digitallocksmiths.ItsoHce.Itso;

import java.util.ArrayList;
import java.util.List;

// An ITSO value record group (VRG), as stored:
//      [2-byte header] [1..5 value records, 15 bytes each] [optional VGX] [seal]
// The header, as a big-endian u16:
//      & 0xFC00  length: header + records + VGX, in bytes (not the seal); the first byte & 0xFC
//      & 0x03E0  one bit per value record present, the first record at 0x0200
//      & 0x0010  a VGX (value group extension) follows the records
//      & 0x000F  version
//
// Some card types hold more than one stored VRG for an IPE. They make one ValueRecordGroup:
// it keeps the first VRG's header; the value records of all of them are added with AddVr,
// and each one's VGX (if any) with AddVgx. The VRGs come NEWEST FIRST (VCard.VrgGet's rule),
// so the header is the newest VRG's, and the records and VGXs are in newest-first order.
public class ValueRecordGroup {

    public static final int iHEADER_SIZE      = 2;
    public static final int iVR_SLOTS         = 5;                                                  // bits 0x0200 .. 0x0020

    private final byte[]            baHeader;                                                       // the first VRG's
    private final List<ValueRecord> valueRecords = new ArrayList<>();
    private final List<byte[]>      vgxs         = new ArrayList<>();

    public ValueRecordGroup(byte[] baHeader, byte[] baVgx) {                                        // baVgx: null if none
        this.baHeader = baHeader;
        AddVgx(baVgx);
    }

    public void AddVr(ValueRecord valueRecord) {
        valueRecords.add(valueRecord);
    }

    public void AddVgx(byte[] baVgx) {                                                              // null: nothing to add
        if (baVgx != null) vgxs.add(baVgx);
    }

    public byte[]            getHeader()       { return baHeader; }
    public List<ValueRecord> getValueRecords() { return valueRecords; }
    public List<byte[]>      getVgxs()         { return vgxs; }                                     // in the order the VRGs came; empty if none

    // ---- the header's fields: of this group (its first VRG), or of any stored VRG's header
    public int     getLength()                 { return Length(baHeader); }
    public int     getVrBitmap()               { return VrBitmap(baHeader); }
    public boolean HasVgx()                    { return HasVgx(baHeader); }
    public int     getVersion()                { return Version(baHeader); }
    public int     getVrCount()                { return VrCount(baHeader); }
    public boolean VrPresent(int iSlot)        { return (VrBitmap(baHeader) & (0x10 >> iSlot)) != 0; }   // iSlot 0..4

    private static int Header(byte[] baH)      { return ((baH[0] & 0xFF) << 8) | (baH[1] & 0xFF); }
    public static int     Length(byte[] baH)   { return (Header(baH) & 0xFC00) >> 8; }              // in bytes: = first byte & 0xFC
    public static int     VrBitmap(byte[] baH) { return (Header(baH) & 0x03E0) >> 5; }              // 5 bits, record 1 in the top bit (0x10)
    public static boolean HasVgx(byte[] baH)   { return (Header(baH) & 0x0010) != 0; }
    public static int     Version(byte[] baH)  { return  Header(baH) & 0x000F; }
    public static int     VrCount(byte[] baH)  { return Integer.bitCount(VrBitmap(baH)); }
}
