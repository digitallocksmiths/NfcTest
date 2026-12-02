package com.digitallocksmiths.ItsoHce.Itso;

import java.util.ArrayList;
import java.util.List;

// An ITSO value record group: its value records, added one at a time with AddVr.
public class ValueRecordGroup {

    private final List<ValueRecord> valueRecords;

    public ValueRecordGroup() {
        this.valueRecords = new ArrayList<>();                                                      // starts empty
    }

    public void AddVr(ValueRecord valueRecord) {
        valueRecords.add(valueRecord);
    }

    public List<ValueRecord> getValueRecords() { return valueRecords; }
}
