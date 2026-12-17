package com.digitallocksmiths.ItsoHce.VcardCmd12;

import java.util.ArrayList;
import java.util.List;
import android.util.Log;

import com.digitallocksmiths.ItsoHce.Apdu;
import com.digitallocksmiths.ItsoHce.VCard;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.nio.ByteBuffer;


public class Cmd12 extends VCard {
    private static final String TAG = "Cmd12";

    // CONSTANTS
    private static final int    iKEY_SIZE       = 16;                                               // 2K3DES keys
    private static final int    iKEY_COUNT_MASK = 0x0F;                                             // key settings 2: number of keys in bits 0..3
    private static final int    iSID_MAX        = 0x1F;                                             // DESFire file numbers 0..31
    private static final int    iSERIAL_FILE    = 1 + 1 + 2 + 2 + 1;                                // a file's serialized fixed part: bSid bCm sAttib sAttib2 fBackup

    private static class DFile {                                                                    // a DESFire standard/backup data file
        byte    bSid;                                                                               //      file number
        byte    bCm;                                                                                //      comms mode: 0 plain, 1 MAC, 3 enciphered
        short   sAttib;                                                                             //      access rights
        short   sAttib2;                                                                            //      access rights, second set
        boolean fBackup;                                                                            //      backup data file, rather than standard
        byte[]  baBody;                                                                             //      contents: its length is the file's size
    }

    // ==========================================================================
    // NV variables
    //      This is the stuff we preserve. In a card it would be in NVM.
    //      Delivered by JsonParse, thereafter ImageSerialize/ImageDeserialize.
    //

    private byte          bKeysetting1;                                                             // DESFire application key settings 1
    private byte          bKeysetting2;                                                             // DESFire application key settings 2: the key count
    private byte[][]      aKey;                                                                     // app management, CM file, [anonymised shell], [ISAM-less read]
    private final DFile[] aFile;                                                                    // 0..S-1 the sectors, then 0x1F the FCI

    // ========================================
    // Constructor
    //      Files are allocated from the shell's
    //      S (S sectors plus the FCI file), and
    //      populated later.
    // ========================================
    public Cmd12(byte[] baShell)  throws VCard.VirtualCardException {
        super(baShell);
        setName("CMD 12");

        aFile = new DFile[(shell.getS() & 0xFF) + 1];
        for (int i = 0; i < aFile.length; i++) {
            aFile[i] = new DFile();
        }
        aKey = new byte[0][];
    }

    // ========================================
    // getImageSize()
    //    Return the size of the serialized image in bytes.
    // ========================================
    protected int   getImageSize() {                                                                // subclasses indicate their own storage volume requirements
        Log.d(TAG, "getImageSize");
        int iSize = 1 + 1 +                                                                         // bKeysetting1, bKeysetting2
                    4;                                                                              // key count
        for (byte[] baKey : aKey) {
            iSize += SerializeOverhead + baKey.length;
        }
        for (DFile file : aFile) {
            iSize += iSERIAL_FILE + SerializeOverhead + file.baBody.length;
        }
        return iSize;
    }

    // ========================================
    // ImageDeserialize()
    //      Make a new VCard from NVM store.
    //      The order is ImageSerialize's.
    // ========================================
    protected void  ImageDeserialize(ByteBuffer buffer) throws VirtualCardException {               // subclasses populate their working variables here.
        Log.d(TAG, "ImageDeserialize");
        try {
            bKeysetting1 = buffer.get();
            bKeysetting2 = buffer.get();
            int iKeys    = buffer.getInt();
            if (iKeys < 0 || iKeys > iKEY_COUNT_MASK) { throw new VirtualCardException("Corrupt Image File"); }
            aKey = new byte[iKeys][];
            for (int i = 0; i < iKeys; i++) {
                aKey[i] = DeserializeByteArray(buffer);
            }
            for (DFile file : aFile) {                                                              // S+1 of them, from the shell
                file.bSid    = buffer.get();
                file.bCm     = buffer.get();
                file.sAttib  = buffer.getShort();
                file.sAttib2 = buffer.getShort();
                file.fBackup = buffer.get() != 0;
                file.baBody  = DeserializeByteArray(buffer);
            }
        }
        catch (VirtualCardException e) {
            Log.d(TAG, "ImageDeserialize: Corrupt Image file");
            throw e;
        }
    }


    // ========================================
    // ImageSerialize()
    //      Add this class's image variables
    //      to the buffer.
    // ========================================
    protected void  ImageSerialize(ByteBuffer buffer) {                                             // subclasses serialize their variables here.
        Log.d(TAG, "ImageSerialize");
        buffer.put(bKeysetting1);
        buffer.put(bKeysetting2);
        buffer.putInt(aKey.length);
        for (byte[] baKey : aKey) {
            SerializeByteArray(buffer, baKey);
        }
        for (DFile file : aFile) {
            buffer.put(file.bSid);
            buffer.put(file.bCm);
            buffer.putShort(file.sAttib);
            buffer.putShort(file.sAttib2);
            buffer.put((byte)(file.fBackup ? 1 : 0));
            SerializeByteArray(buffer, file.baBody);
        }
    }

    // ========================================
    // JsonParse(JSONObject szJsonCardImage)
    //      Make a new VCard from the JSON image.
    //      Every member is required.
    //      KeyList: as many 16-byte keys as key
    //          settings 2 says.
    //      FileList: S+1 files (the shell's S
    //          sectors and the FCI), file numbers
    //          0..31 and no two the same. A file
    //          is not limited to B bytes: the log
    //          and the FCI are longer.
    // ========================================
    protected void  JsonParse(JSONObject jsonCardImage) throws JSONException, VirtualCardException {  // parse the JSON image into the CM Image.
        Log.d(TAG, "JsonParse");

        // shell was read and parsed by the caller.
        bKeysetting1 = (byte) JsonInt(jsonCardImage, "bKeysetting1", 0xFF);
        bKeysetting2 = (byte) JsonInt(jsonCardImage, "bKeysetting2", 0xFF);

        JSONArray keyList = jsonCardImage.getJSONArray("KeyList");
        int iKeys = bKeysetting2 & iKEY_COUNT_MASK;
        if (keyList.length() != iKeys) {
            Fail("KeyList has " + keyList.length() + " keys, bKeysetting2 says " + iKeys);
        }
        aKey = new byte[iKeys][];
        for (int i = 0; i < iKeys; i++) {
            byte[] baKey = keyList.isNull(i) ? null : DecodeStringToByteArray(keyList.getString(i));
            if (baKey == null || baKey.length != iKEY_SIZE) {
                Fail("key " + i + " is " + (baKey == null ? "missing" : baKey.length + " bytes") + ", must be " + iKEY_SIZE + " bytes");
            }
            aKey[i] = baKey;
        }

        JSONArray fileList = jsonCardImage.getJSONArray("FileList");
        if (fileList.length() != aFile.length) {
            Fail("FileList has " + fileList.length() + " files, the shell's S+1 is " + aFile.length);
        }
        boolean[] afSidUsed = new boolean[iSID_MAX + 1];
        for (int i = 0; i < aFile.length; i++) {
            JSONObject json = fileList.getJSONObject(i);
            DFile      file = aFile[i];
            int iSid = JsonInt(json, "bSid", iSID_MAX);
            if (afSidUsed[iSid]) { Fail("file " + i + ": bSid " + iSid + " is used twice"); }
            afSidUsed[iSid] = true;
            file.bSid    = (byte)  iSid;
            file.bCm     = (byte)  JsonInt(json, "bCm",     0xFF);
            file.sAttib  = (short) JsonInt(json, "sAttib",  0xFFFF);
            file.sAttib2 = (short) JsonInt(json, "sAttib2", 0xFFFF);
            file.fBackup = json.getBoolean("fBackup");
            file.baBody  = DecodeJsonByteArray(json, "baBody");
            if (file.baBody == null || file.baBody.length == 0) { Fail("file " + iSid + ": baBody is missing"); }
        }
        // If we are successful the caller will save the image.
    }

    private static int JsonInt(JSONObject json, String szKey, int iMax) throws JSONException, VirtualCardException {  // a required number, 0..iMax
        int i = json.getInt(szKey);
        if (i < 0 || i > iMax) { Fail(szKey + " is " + i + ", must be 0.." + iMax); }
        return i;
    }

    private static void Fail(String szWhy) throws VirtualCardException {                            // the import's catch hides the message, so log it too
        Log.d(TAG, "JsonParse: " + szWhy);
        throw new VirtualCardException("Cmd12: " + szWhy);
    }

    // ========================================
    // JsonMerge(JSONObject jsonCardImage)
    //      merge an update into a stored card.
    // ========================================
    protected void  JsonMerge(JSONObject jsonCardImage) throws JSONException, VirtualCardException {
        Log.d(TAG, "JsonMerge");
        // ToDo: merge the Json update here.
    }

    // ========================================
    // JsonExport()
    //      Add the CM image to the JSON export:
    //      the whole image, as JsonParse reads it,
    //      KeyList included. The export is
    //      encrypted for the host.
    // ========================================
    protected void  JsonExport(JSONObject jsonCardImage) throws JSONException {                     // Add data to the JSON object.
        Log.d(TAG, "JsonExport");

        jsonCardImage.put("bKeysetting1", bKeysetting1 & 0xFF);
        jsonCardImage.put("bKeysetting2", bKeysetting2 & 0xFF);
        JSONArray keyList = new JSONArray();
        for (byte[] baKey : aKey) {
            keyList.put(EncodeByteArrayToString(baKey));
        }
        jsonCardImage.put("KeyList", keyList);
        JSONArray fileList = new JSONArray();
        for (DFile file : aFile) {
            JSONObject json = new JSONObject();
            json.put("bSid",    file.bSid    & 0xFF);
            json.put("bCm",     file.bCm     & 0xFF);
            json.put("sAttib",  file.sAttib  & 0xFFFF);
            json.put("sAttib2", file.sAttib2 & 0xFFFF);
            json.put("fBackup", file.fBackup);
            EncodeJsonByteArray(json, "baBody", file.baBody);
            fileList.put(json);
        }
        jsonCardImage.put("FileList", fileList);
    }

    // ========================================
    // Reset()
    //      clear/init working variables.
    //      return the FCI
    // ========================================
    public void Reset() {                                                                           // Card reset
        Log.d(TAG, "Reset");
        // ToDo: Clear CM Ram vars here.
    }

    // ========================================
    // Dispose()
    //      overwrite secret data before the
    //      instance is left to the GC.
    // ========================================
    public void Dispose() {                                                                         // Card disposal
        Log.d(TAG, "Dispose");

        for (byte[] baKey : aKey) {                                                                 // Raw key material
            Scrub(baKey);                                                                           //
        }                                                                                           //
        aKey = new byte[0][];                                                                       //
    }

    // ========================================
    // DeleteCheck()
    //      may this card's image be deleted?
    // ========================================
    public DeletePolicy DeleteCheck() {
        return DeletePolicy.ASK;                                                                    // ToDo: decide once Cmd12 holds real data.
    }

    // ========================================
    // Select()
    //      Construct and return the FCI
    // ========================================
    public byte[] Select(byte[] baAid) {                                                            // Card select
        Log.d(TAG, "Select");                                                                       // Build FCI
        // ToDo: Build the FCI here.
        return WrapAsFci(baAid, new byte[] { (byte)0xA5, 0x03, (byte)0x80, 1, 12});
    }

    // ========================================
    // Dispatch()
    //      process the APDU
    //      return via exception
    // ========================================
    protected void Dispatch(Apdu apdu)   throws Apdu.ExitException, VCardIntegrityException {                                                         // Card dispatch
        Log.d(TAG, "Dispatch");
        // ToDo: Process APDUs here.
        ApduException.Throw(Apdu.SW.INS_NOT_SUPPORTED);
    }

    // ========================================
    // ITSO data (abstract implementations)
    //      stubs: this card type does not
    //      expose its ITSO data yet.
    // ========================================

    @Override
    protected byte[] getShell() {
        return new byte[0];
    }

    @Override
    protected byte[] getDirectory() {
        return new byte[0];
    }

    @Override
    protected List<byte[]> getIpe() {
        return new ArrayList<>();
    }

    // When implemented: one element per IPE slot, each a list of that IPE's stored VRGs.
    // If an IPE can have more than one VRG, list them NEWEST FIRST: see VCard.getVrg.
    @Override
    protected List<List<byte[]>> getVrg() {
        return new ArrayList<>();
    }

    @Override
    protected List<byte[]> getLog() {
        return new ArrayList<>();
    }
}
