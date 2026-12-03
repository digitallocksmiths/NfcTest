package com.digitallocksmiths.ItsoHce.Itso;

// Small tools shared by the ITSO structures.
public final class  Helpers {

    private Helpers() {}

    // ITSO structures are packed bit strings, most significant bit first.
    // Returns the iLength bits (1..32) that start at bit iStart, where bit 0 is the MSB of ba[0].
    public static int Bits(byte[] ba, int iStart, int iLength) {
        int  iFirst = iStart / 8;                                                                   // first and last bytes the field touches
        int  iLast  = (iStart + iLength - 1) / 8;
        long l      = 0;
        for (int j = iFirst; j <= iLast; j++) { l = (l << 8) | (ba[j] & 0xFF); }
        return (int) ((l >> ((iLast + 1) * 8 - iStart - iLength)) & ((1L << iLength) - 1));
    }
}
