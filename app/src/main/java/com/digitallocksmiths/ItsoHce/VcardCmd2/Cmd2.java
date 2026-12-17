package com.digitallocksmiths.ItsoHce.VcardCmd2;

import java.util.ArrayList;
import java.util.List;
import android.util.Log;

import com.digitallocksmiths.ItsoHce.Apdu;
import com.digitallocksmiths.ItsoHce.VCard;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.nio.ByteBuffer;


public class Cmd2 extends VCard {
    private static final String TAG = "Cmd2";

    // CONSTANTS
    private static final int    iKEY_SIZE       = 16;                                               // 2K3DES mutual authentication keys
    private static final int    iPASSWORD_SIZE  =  8;                                               // one password per sector

    private static class Sector {                                                                   // Sector is a storage unit: its password and its data
        byte[] baPwd;                                                                               //      iPASSWORD_SIZE bytes
        byte[] baData;                                                                              //      up to B bytes (the directory sectors are shorter)
    }

    // ==========================================================================
    // NV variables
    //      This is the stuff we preserve. In a card it would be in NVM.
    //      Delivered by JsonParse, thereafter ImageSerialize/ImageDeserialize.
    //

    private byte[]   baFci;                                                                         // the complete FCI (6F ... A5 ...), as delivered
    private byte[]   baAuthDesKeyA;                                                                 // mutual authentication key A
    private byte[]   baAuthDesKeyB;                                                                 // mutual authentication key B
    private final Sector[] aSector;                                                                 // 0..S-1: 0 the shell, S-2 and S-1 the directory

    // ========================================
    // Constructor
    //      Sectors are allocated from the
    //      shell's S, and populated later.
    // ========================================
    public Cmd2(byte[] baShell)  throws VCard.VirtualCardException {
        super(baShell);
        setName("CMD 2");

        aSector = new Sector[shell.getS() & 0xFF];
        for (int i = 0; i < aSector.length; i++) {
            aSector[i] = new Sector();
        }
    }

    // ========================================
    // getImageSize()
    //    Return the size of the serialized image in bytes.
    // ========================================
    protected int   getImageSize() {                                                                // subclasses indicate their own storage volume requirements
        Log.d(TAG, "getImageSize");
        int iSize = SerializeOverhead + baFci.length +
                    SerializeOverhead + baAuthDesKeyA.length +
                    SerializeOverhead + baAuthDesKeyB.length;
        for (Sector sector : aSector) {
            iSize += SerializeOverhead + sector.baPwd.length +
                     SerializeOverhead + sector.baData.length;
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
            baFci         = DeserializeByteArray(buffer);
            baAuthDesKeyA = DeserializeByteArray(buffer);
            baAuthDesKeyB = DeserializeByteArray(buffer);
            for (Sector sector : aSector) {                                                         // S of them, from the shell
                sector.baPwd  = DeserializeByteArray(buffer);
                sector.baData = DeserializeByteArray(buffer);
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
        SerializeByteArray(buffer, baFci);
        SerializeByteArray(buffer, baAuthDesKeyA);
        SerializeByteArray(buffer, baAuthDesKeyB);
        for (Sector sector : aSector) {
            SerializeByteArray(buffer, sector.baPwd);
            SerializeByteArray(buffer, sector.baData);
        }
    }

    // ========================================
    // JsonParse(JSONObject szJsonCardImage)
    //      Make a new VCard from the JSON image.
    //      Every member is required, and the
    //      sectors must fit the shell's geometry:
    //      S of them, each no more than B bytes.
    //      Sector data is kept as delivered: it
    //      is not padded to B.
    // ========================================
    protected void  JsonParse(JSONObject jsonCardImage) throws JSONException, VirtualCardException {  // parse the JSON image into the CM Image.
        Log.d(TAG, "JsonParse");

        // shell was read and parsed by the caller.
        int iB = shell.getB() & 0xFF;                                                               // sector size in bytes

        baAuthDesKeyA = JsonRequired(jsonCardImage, "baAuthDesKeyA");
        baAuthDesKeyB = JsonRequired(jsonCardImage, "baAuthDesKeyB");
        if (baAuthDesKeyA.length != iKEY_SIZE) { Fail("baAuthDesKeyA is " + baAuthDesKeyA.length + " bytes, must be " + iKEY_SIZE); }
        if (baAuthDesKeyB.length != iKEY_SIZE) { Fail("baAuthDesKeyB is " + baAuthDesKeyB.length + " bytes, must be " + iKEY_SIZE); }

        JSONArray sectorList = jsonCardImage.getJSONArray("SectorList");
        if (sectorList.length() != aSector.length) {
            Fail("SectorList has " + sectorList.length() + " sectors, the shell's S is " + aSector.length);
        }
        for (int i = 0; i < aSector.length; i++) {
            JSONObject sector = sectorList.getJSONObject(i);
            byte[] baPwd  = JsonRequired(sector, "baPwd");
            byte[] baData = JsonRequired(sector, "baData");
            if (baPwd.length != iPASSWORD_SIZE) { Fail("sector " + i + ": baPwd is " + baPwd.length + " bytes, must be " + iPASSWORD_SIZE); }
            if (baData.length > iB)             { Fail("sector " + i + ": baData is " + baData.length + " bytes, B is " + iB); }
            aSector[i].baPwd  = baPwd;
            aSector[i].baData = baData;
        }
        // If we are successful the caller will save the image.

        baDirSize[0] = (byte)(aSector[aSector.length -1].baData.length);                            // size of the directory file

        ArrayList<byte[]> efParams = new ArrayList<>();                                             // the E0 contents:
        efParams.add(TlvBuild((byte)0xC1, baMutualAuth));                                           //      Mutual authentication algorithm support
        efParams.add(TlvBuild((byte)0xC2, baVerifyCmd));                                            //      Verify command parameter
        efParams.add(TlvBuild((byte)0xC3, baEFShortId));                                            //      Storage EF short file ID
        efParams.add(TlvBuild((byte)0xC4, baDirSize));                                              //      Directory size
        efParams.add(TlvBuild((byte)0xC5, baAntiTear));                                             //      Anti-tear mechanism
        efParams.add(TlvBuild((byte)0xC7, baITSOPath));                                             //      ITSO DF path
        baEfParams = TlvList(efParams);

        ArrayList<byte[]> a5 = new ArrayList<>();                                                   // 6F { 84 <AID>, A5 { C0 <baShell>, E0 <baEfParams> } }
        a5.add(TlvBuild((byte)0xC0, baShell));                                                      //      the shell
        a5.add(TlvBuild((byte)0xE0, baEfParams));                                                  //      the EF parameters
        baFci = WrapAsFci((baAid.length > 0) ? baAid : null, TlvBuild((byte)0xA5, a5));             // no AID imported: no 84
    }

    private       byte[] baEfParams;
    private final byte[] baMutualAuth = { 0x03, 0x00, 0x00, 0x00 };                                  // Mutual authentication algorithm support
    private final byte[] baVerifyCmd  = { 0x00, 0x00 };                                              // Verify command parameter
    private final byte[] baEFShortId  = { 0x01 };                                                    // Storage EF short file ID
    private       byte[] baDirSize    = { 0x30 };                                                    // Directory size
    private final byte[] baAntiTear   = { 0x01 };                                                    // Anti-tear mechanism
    private final byte[] baITSOPath   = { 0x00, 0x01 };                                              // ITSO DF path





    private static byte[] JsonRequired(JSONObject json, String szKey) throws VirtualCardException { // a member that must be present and not null
        byte[] ba = DecodeJsonByteArray(json, szKey);
        if (ba == null || ba.length == 0) { Fail(szKey + " is missing"); }
        return ba;
    }

    private static void Fail(String szWhy) throws VirtualCardException {                            // the import's catch hides the message, so log it too
        Log.d(TAG, "JsonParse: " + szWhy);
        throw new VirtualCardException("Cmd2: " + szWhy);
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
    //      keys and passwords included. The export
    //      is encrypted for the host. The FCI is
    //      not exported: the card builds it.
    // ========================================
    protected void  JsonExport(JSONObject jsonCardImage) throws JSONException {                     // Add data to the JSON object.
        Log.d(TAG, "JsonExport");

        EncodeJsonByteArray(jsonCardImage, "baAuthDesKeyA", baAuthDesKeyA);
        EncodeJsonByteArray(jsonCardImage, "baAuthDesKeyB", baAuthDesKeyB);
        JSONArray sectorList = new JSONArray();
        for (Sector sector : aSector) {
            JSONObject json = new JSONObject();
            EncodeJsonByteArray(json, "baPwd",  sector.baPwd);
            EncodeJsonByteArray(json, "baData", sector.baData);
            sectorList.put(json);
        }
        jsonCardImage.put("SectorList", sectorList);
    }

    // ========================================
    // Reset()
    //      clear/init working variables.
    //      return the FCI
    // ========================================
    public void Reset() {                                                                           // Card reset
        // ToDo: Clear CM Ram vars here.
        Log.d(TAG, "Reset");
    }

    // ========================================
    // Dispose()
    //      overwrite secret data before the
    //      instance is left to the GC.
    // ========================================
    public void Dispose() {                                                                         // Card disposal
        Log.d(TAG, "Dispose");

        Scrub(baAuthDesKeyA);                                                                       // Raw key material
        Scrub(baAuthDesKeyB);                                                                       //
        baAuthDesKeyA = baAuthDesKeyB = null;                                                       //

        for (Sector sector : aSector) {                                                             // Passwords
            Scrub(sector.baPwd);                                                                    //
        }                                                                                           //
    }

    // ========================================
    // DeleteCheck()
    //      may this card's image be deleted?
    // ========================================
    public DeletePolicy DeleteCheck() {
        return DeletePolicy.ASK;                                                                    // ToDo: decide once Cmd2 holds real data.
    }


    // ========================================
    // Select()
    //      Return the FCI: the complete
    //      6F ... A5 ... the image delivered.
    //      baAid, the AID selected, is not used.
    // ========================================
    public byte[] Select(byte[] baAid) {                                                            // Card select
        Log.d(TAG, "Select");
        return baFci;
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
