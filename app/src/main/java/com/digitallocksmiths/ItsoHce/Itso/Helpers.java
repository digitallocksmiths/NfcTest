package com.digitallocksmiths.ItsoHce.Itso;

import java.util.Calendar;
import java.util.GregorianCalendar;
import java.util.Locale;
import java.util.TimeZone;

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

    // An ITSO DATE (days since 1 January 1997) as yyyy-mm-dd.
    // GregorianCalendar, not java.time: java.time needs Android 8, minSdk is 24 (Android 7).
    public static String Date2Text(int iDays) {
        Calendar c = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        c.clear();
        c.set(1997, Calendar.JANUARY, 1);
        c.add(Calendar.DAY_OF_MONTH, iDays);
        return String.format(Locale.ROOT, "%04d-%02d-%02d",
                c.get(Calendar.YEAR), c.get(Calendar.MONTH) + 1, c.get(Calendar.DAY_OF_MONTH));
    }

    // An ITSO DTS (minutes since 1 January 1997 00:00) as "yyyy-mm-dd, hh:mm:ss".
    // Minutes only, so the seconds are always 00.
    public static String DateTime2Text(int iMinutes) {
        Calendar c = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        c.clear();
        c.set(1997, Calendar.JANUARY, 1);
        c.add(Calendar.MINUTE, iMinutes);
        return String.format(Locale.ROOT, "%04d-%02d-%02d, %02d:%02d:%02d",
                c.get(Calendar.YEAR), c.get(Calendar.MONTH) + 1, c.get(Calendar.DAY_OF_MONTH),
                c.get(Calendar.HOUR_OF_DAY), c.get(Calendar.MINUTE), c.get(Calendar.SECOND));
    }
}
