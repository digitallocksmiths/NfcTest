package com.digitallocksmiths.ItsoHce.Itso;

// An ITSO TT log record (named TTLog, not Log, to keep it apart from android.util.Log).
// For now it only holds the raw bytes; decoding comes later.
public class TTLog {

    private final byte[] baLog;

    public TTLog(byte[] baLog) {
        this.baLog = baLog;
    }

    public byte[] getRaw()          { return baLog; }

    // only applicable on 5 byte TTLog records (i.e. the first one. it is the Directory entry)
    public boolean  getLPF()   { return Directory.getElog_LPF(baLog);   }
    public byte     getPTR()   { return Directory.getElog_PTR(baLog);  }
    public byte     getEEI()   { return Directory.getElog_EEI(baLog);  }
    public int      getDTS()   { return Directory.getElog_DTS(baLog); }
    public byte     getRO()    { return Directory.getElog_RO(baLog);  }
    public byte     getPTLBM() { return Directory.getElog_PTLBM(baLog); }



}
