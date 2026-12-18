package com.digitallocksmiths.ItsoHce.VcardCmd2;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import android.os.SystemClock;
import android.util.Log;

import com.digitallocksmiths.ItsoHce.Apdu;
import com.digitallocksmiths.ItsoHce.VCard;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.nio.ByteBuffer;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;


public class Cmd2 extends VCard {
    private static final String TAG = "Cmd2";

    // CONSTANTS
    private static final int    iCHALLENGE_SIZE =   8;                                              // The size of the Mutual Authenticate random challenge
    private static final int    iMAX_AUTH_DELAY =   2000;                                           // ms: the most one GET CHALLENGE waits, both delays together
    private static final int    iAUTH_DELAY_STEP =  10;                                             // ms of hold-off per count of iChallengeCount / iAuthVelocityChecker / iVerifyFailures
    private static final int    iKEY_SIZE       = 16;                                               // 2K3DES mutual authentication keys
    private static final int    iPASSWORD_SIZE  =  8;                                               // one password per sector

    private static final short  sC6_C7_Dfid     = (short)0xDf10;                                    //  Note we only cater for 2 byte long paths using the same DF for C6 & C7
    private static final byte   bC3_Sfid        = (byte)0x01;                                       // Our Short file identifier
    private static final short  nC2_P1P2_Verify = (short)0x0040;                                    // Verify's parameters
    private static final byte   bC1_P1          = 0x00;
    private static final byte   bC1_P2ext       = 0x00;
    private static final byte   bC1_P2int       = 0x00;

    private static class Sector {                                                                   // Sector is a storage unit: its password and its data
        byte[] baPwd;                                                                               //      iPASSWORD_SIZE bytes
        byte[] baData;                                                                              //      up to B bytes (the directory sectors are shorter)
    }

    // ==========================================================================
    // Clear on reset 'RAM' variables

    public byte[]  baChallenge           = new byte[iCHALLENGE_SIZE];                               // Mutual Authenticat Challenge (random data)
    public byte[]  baChallengeTemp       = new byte[iCHALLENGE_SIZE];                               // Holds the mangled Challenge delivered to the IFD.
    private sbool  sfAuthenticated       = sbool.False;                                             // secure boolean flag vars. Are we fully authenticated ?


    // ==========================================================================
    // NV variables
    //      This is the stuff we preserve. In a card it would be in NVM.
    //      Delivered by JsonParse, thereafter ImageSerialize/ImageDeserialize.
    //

    private       byte[]   baFci;                                                                   // the complete FCI (6F ... A5 ...), as delivered
    private       byte[]   baAuthDesKeyA;                                                           // mutual authentication key A
    private       byte[]   baAuthDesKeyB;                                                           // mutual authentication key B
    private final Sector[] aSector;                                                                 // 0..S-1: 0 the shell, S-2 and S-1 the directory

    private       byte[] baEfParams;                                                                // the E0 contents, built by JsonParse
    private       byte[] baMutualAuth = { 0x03, bC1_P1, bC1_P2ext, bC1_P2int };                     // Mutual authentication algorithm support
    private       byte[] baVerifyCmd  = { (nC2_P1P2_Verify>>8), (nC2_P1P2_Verify & 0xFF)};          // Verify command parameter
    private       byte[] baEFShortId  = { bC3_Sfid };                                               // Storage EF short file ID
    private       byte[] baDirSize    = { 0x30 };    /* gets filled from the real delivered dir */  // Directory size
    private       byte[] baAntiTear   = { 0x01 };                                                   // Anti-tear mechanism
    private       byte[] baITSOPath   = { (byte)(sC6_C7_Dfid>>8), (byte)(sC6_C7_Dfid & 0xFF) };     // ITSO DF path
                                                                                                    // the initial values are a new card's: once saved, the image's are used


    // ==========================================================================
    // Working variables
    //

    private       SecretKey       DesKeyA;                                                                      // initialized on image load.
    private       SecretKey       DesKeyB;                                                          //

    private       SecretKey       SessionKey;                                                       // ephemeral session key.
    private       byte[]          baSessionKey;                                                     // its raw bytes, kept so they can be wiped
    private final SecureRandom    Rng;                                                              // Random generator.
    private final Cipher          Cip;                                                              // challenge processor/SK generator.
    private final Cipher          Sig;                                                              // MAC verifyer/generator. (In Java, DES needs to use a Cipher and use the chained IV)

    private       int            iAuthVelocityChecker;                                              // Authentication velocity check: NV, see setVelocity
    private       boolean        fVelocityDirty;                                                    //      changed since the image was last saved
    private static final java.util.Map<String, Integer> mapVelocity = new java.util.HashMap<>();   //      each card's live count, by card id: survives a reselect

    // ToDo: make bAuth bAutheState;
    private       byte            bAuth;                                                            // Authentication state                     // bitmap   = Mutual Auth state 0:none, 1:GetChallenge, 2:Internal Auth, 4:external Auth have been performed.
    private       byte            bNotAuth;	                                                        // inverted                                 //
    private       byte            bDF;                                                              // currently selected directory             // 0..S_MAX = sector sub-directory, 0xFF == root/application directory
    private       byte            bEF;                                                              // currently selected file                  // 0/1      = The file has been selected via long file ID 0x0001
    private       byte            bVerified;                                                        // password verified                        // 0/1      = The password has been verified.
    private       int             iChallengeCount;                                                  // number of GetChallenges since Select.    // 0,1,,2,...
    private       int             iVerifyFailures;                                                  // consecutive failed VERIFYs since Select. // 0,1,,2,...

    final static byte 	AUTH_STATE_CLEAR  		= (byte)0x00;
    final static byte 	AUTH_STATE_CHALLENGE 	= (byte)0x01;
    final static byte 	AUTH_STATE_INTERNAL  	= (byte)0x02;
    final static byte 	AUTH_STATE_EXTERNAL		= (byte)0x04;
    final static byte 	AUTH_STATE_COMPLETE  	= (byte)0x07;
    final static byte 	AUTH_STATE_FAILED  		= (byte)0xFF;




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

        try {
            Rng  = new SecureRandom();
            Cip  = Cipher.getInstance("DESede/CBC/NoPadding");
            Sig  = Cipher.getInstance("DESede/CBC/NoPadding");
        } catch (NoSuchAlgorithmException | NoSuchPaddingException e) {
            Log.e(TAG, "Cmd2: Crypto trouble ", e);
            throw new VCard.VirtualCardException("Crypto Algorithm missing");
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
        iSize += SerializeOverhead + baEfParams.length +
                 SerializeOverhead + baMutualAuth.length +
                 SerializeOverhead + baVerifyCmd.length +
                 SerializeOverhead + baEFShortId.length +
                 SerializeOverhead + baDirSize.length +
                 SerializeOverhead + baAntiTear.length +
                 SerializeOverhead + baITSOPath.length +
                 SerializeOverhead + 4;                                                             // iAuthVelocityChecker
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
            DesKeyA       = ConstructDesKey(baAuthDesKeyA);                                         // the key objects mutual authentication uses
            DesKeyB       = ConstructDesKey(baAuthDesKeyB);                                         //
            for (Sector sector : aSector) {                                                         // S of them, from the shell
                sector.baPwd  = DeserializeByteArray(buffer);
                sector.baData = DeserializeByteArray(buffer);
            }
            baEfParams    = DeserializeByteArray(buffer);
            baMutualAuth  = DeserializeByteArray(buffer);
            baVerifyCmd   = DeserializeByteArray(buffer);
            baEFShortId   = DeserializeByteArray(buffer);
            baDirSize     = DeserializeByteArray(buffer);
            baAntiTear    = DeserializeByteArray(buffer);
            baITSOPath    = DeserializeByteArray(buffer);
            byte[] baVelocity = DeserializeByteArray(buffer);                                       // the velocity count when last saved
            if (baVelocity.length != 4) {
                throw new VirtualCardException("Corrupt image: velocity count is " + baVelocity.length + " bytes");
            }
            synchronized (mapVelocity) {                                                            // this process's count is newer than the
                Integer iLive = mapVelocity.get(getCardId());                                       //      image's: the image is only saved lazily
                iAuthVelocityChecker = (iLive != null) ? iLive : ByteBuffer.wrap(baVelocity).getInt();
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
        SerializeByteArray(buffer, baEfParams);
        SerializeByteArray(buffer, baMutualAuth);
        SerializeByteArray(buffer, baVerifyCmd);
        SerializeByteArray(buffer, baEFShortId);
        SerializeByteArray(buffer, baDirSize);
        SerializeByteArray(buffer, baAntiTear);
        SerializeByteArray(buffer, baITSOPath);
        SerializeByteArray(buffer, ByteBuffer.allocate(4).putInt(iAuthVelocityChecker).array());
        fVelocityDirty = false;                                                                     // the image now holds the count
    }

    // ========================================
    // JsonParse(JSONObject szJsonCardImage)
    //      Make a new VCard from the JSON image.
    //      Every member is required, except a
    //      sector's baData: null or absent makes
    //      a B-byte file of zeros. The sectors
    //      must fit the shell's geometry: S of
    //      them, each no more than B bytes.
    //      Sectors 0 .. S-3 are padded with zeros
    //      to B; the last two (the directory)
    //      keep their size, which must match.
    // ========================================
    protected void  JsonParse(JSONObject jsonCardImage) throws JSONException, VirtualCardException {  // parse the JSON image into the CM Image.
        Log.d(TAG, "JsonParse");

        // shell was read and parsed by the caller.
        int iB = shell.getB() & 0xFF;                                                               // sector size in bytes

        synchronized (mapVelocity) { mapVelocity.remove(getCardId()); }                             // a new card: no velocity count from a deleted one
        iAuthVelocityChecker = 0;                                                                   //

        baAuthDesKeyA = JsonRequired(jsonCardImage, "baAuthDesKeyA");
        baAuthDesKeyB = JsonRequired(jsonCardImage, "baAuthDesKeyB");
        if (baAuthDesKeyA.length != iKEY_SIZE) { Fail("baAuthDesKeyA is " + baAuthDesKeyA.length + " bytes, must be " + iKEY_SIZE); }
        if (baAuthDesKeyB.length != iKEY_SIZE) { Fail("baAuthDesKeyB is " + baAuthDesKeyB.length + " bytes, must be " + iKEY_SIZE); }
        DesKeyA = ConstructDesKey(baAuthDesKeyA);                                                   // the key objects mutual authentication uses
        DesKeyB = ConstructDesKey(baAuthDesKeyB);                                                   //

        JSONArray sectorList = jsonCardImage.getJSONArray("SectorList");
        if (sectorList.length() != aSector.length) {
            Fail("SectorList has " + sectorList.length() + " sectors, the shell's S is " + aSector.length);
        }
        if (aSector.length < 2) {
            Fail("the shell's S is " + aSector.length + ", must be at least 2 (the last two sectors are the directory)");
        }
        for (int i = 0; i < aSector.length; i++) {
            JSONObject sector = sectorList.getJSONObject(i);
            byte[] baPwd  = JsonRequired(sector, "baPwd");
            byte[] baData = DecodeJsonByteArray(sector, "baData");                                  // null or absent: allowed, see below
            if (baPwd.length != iPASSWORD_SIZE) { Fail("sector " + i + ": baPwd is " + baPwd.length + " bytes, must be " + iPASSWORD_SIZE); }
            if ((baData == null) || (baData.length == 0)) {                                         // no data: a B-byte file of zeros
                baData = new byte[iB];                                                              //
            }                                                                                       //
            if (baData.length > iB)             { Fail("sector " + i + ": baData is " + baData.length + " bytes, B is " + iB); }
            if (i < aSector.length - 2) {                                                           // sectors 0 .. S-3 are B bytes:
                baData = Arrays.copyOf(baData, iB);                                                 //      short data is padded with zeros
            }                                                                                       // S-2 & S-1 keep their own size
            aSector[i].baPwd  = baPwd;
            aSector[i].baData = baData;
        }
        int iDirA = aSector[aSector.length - 2].baData.length;                                     // the last two sectors must be the same size
        int iDirB = aSector[aSector.length - 1].baData.length;                                     //      (C4 gives it)
        if (iDirA != iDirB) {
            Fail("sectors " + (aSector.length - 2) + " and " + (aSector.length - 1) + " are " + iDirA + " and " + iDirB + " bytes, must be equal");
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
        a5.add(TlvBuild((byte)0xE0, baEfParams));                                                   //      the EF parameters
        baFci = WrapAsFci((baAid.length > 0) ? baAid : null, TlvBuild((byte)0xA5, a5));             // no AID imported: no 84
    }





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
    //      Merge an update into this, a stored
    //      card. A member present in the JSON
    //      replaces the card's; a null or absent
    //      one is kept.
    //      SectorList merges sector by sector:
    //      element i updates sector i, and a null
    //      or missing element leaves it alone.
    //      Within a sector, a null or absent
    //      baPwd or baData keeps the existing
    //      password or file contents. New data
    //      may not be longer than the file (the
    //      shell's B and S cannot change, and the
    //      directory size is in the FCI); short
    //      data is padded with zeros to the file's
    //      size.
    // ========================================
    protected void  JsonMerge(JSONObject jsonCardImage) throws JSONException, VirtualCardException {
        Log.d(TAG, "JsonMerge");

        byte[] ba;
        if (((ba = DecodeJsonByteArray(jsonCardImage, "baAuthDesKeyA")) != null) && (ba.length > 0)) {
            if (ba.length != iKEY_SIZE) { Fail("baAuthDesKeyA is " + ba.length + " bytes, must be " + iKEY_SIZE); }
            Scrub(baAuthDesKeyA); baAuthDesKeyA = ba; DesKeyA = Destroy(DesKeyA); DesKeyA = ConstructDesKey(ba);
        }
        if (((ba = DecodeJsonByteArray(jsonCardImage, "baAuthDesKeyB")) != null) && (ba.length > 0)) {
            if (ba.length != iKEY_SIZE) { Fail("baAuthDesKeyB is " + ba.length + " bytes, must be " + iKEY_SIZE); }
            Scrub(baAuthDesKeyB); baAuthDesKeyB = ba; DesKeyB = Destroy(DesKeyB); DesKeyB = ConstructDesKey(ba);
        }

        JSONArray sectorList = jsonCardImage.optJSONArray("SectorList");                            // sectors: one by one
        if (sectorList == null) { return; }                                                         //      none: all kept
        if (sectorList.length() > aSector.length) {
            Fail("SectorList has " + sectorList.length() + " sectors, the shell's S is " + aSector.length);
        }
        for (int i = 0; i < sectorList.length(); i++) {
            JSONObject sector = sectorList.optJSONObject(i);                                        // null: leave the sector alone
            if (sector == null) { continue; }                                                       //
            if (((ba = DecodeJsonByteArray(sector, "baPwd")) != null) && (ba.length > 0)) {         // a new password
                if (ba.length != iPASSWORD_SIZE) { Fail("sector " + i + ": baPwd is " + ba.length + " bytes, must be " + iPASSWORD_SIZE); }
                Scrub(aSector[i].baPwd);                                                            //
                aSector[i].baPwd = ba;                                                              //
            }                                                                                       //
            if (((ba = DecodeJsonByteArray(sector, "baData")) != null) && (ba.length > 0)) {        // new file contents
                int iSize = aSector[i].baData.length;                                               //      the file keeps its size
                if (ba.length > iSize) { Fail("sector " + i + ": baData is " + ba.length + " bytes, the file is " + iSize); }
                aSector[i].baData = Arrays.copyOf(ba, iSize);                                       //      short data is padded with zeros
            }                                                                                       // null or absent: the contents are kept
        }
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

        Arrays.fill(baChallenge,     (byte)0);
        Arrays.fill(baChallengeTemp, (byte)0);
        sfAuthenticated       = sbool.False;

        bDF              = (byte)0xFF;                                                              // start in the root directory
        bEF              = (byte)0x00;                                                              //      no file selected
        bVerified        = (byte)0x00;                                                              //      no password presented
        bAuth            = AUTH_STATE_CLEAR;                                                        //      no mutual authentication
        bNotAuth         = (byte)~AUTH_STATE_CLEAR;                                                 //      (its inverse)
        iChallengeCount  = 0;                                                                       //
        iVerifyFailures  = 0;                                                                       //
        SessionKeyClear();                                                                         //      no session key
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
        baAuthDesKeyA    = baAuthDesKeyB = null;                                                    //
        sfAuthenticated  = sbool.invalid;                                                           //

        DesKeyA       = Destroy(DesKeyA);                                                           // Key objects
        DesKeyB       = Destroy(DesKeyB);                                                           //
        SessionKeyClear();                                                                          // Session key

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


    // Commands
    public static final int INS_Select               =  0xA4;
    public static final int INS_GetChallenge         =  0x84;
    public static final int INS_ExternalAuthenticate =  0x82;
    public static final int INS_InternalAuthenticate =  0x88;
    public static final int INS_ReadBinary           =  0xB0;
    public static final int INS_UpdateBinary         =  0xD6;
    public static final int INS_Verify               =  0x20;

    // ========================================
    // Dispatch()
    //      process the APDU
    //      return via exception
    // ========================================
    protected void Dispatch(Apdu apdu)   throws Apdu.ExitException, VCardIntegrityException {                                                         // Card dispatch
        Log.d(TAG, "Dispatch");

        try {
            if (apdu.apduCase == Apdu.ApduCase.Malformed) {                                         // have we been passed a good APDU?
                ApduException.Throw(Apdu.SW.UNKNOWN);                                               //      no, exit asap via the hash monitor
            }                                                                                       //

            if (apdu.Cla == 0x00) {                                                                 // CLA 00
                switch (apdu.Ins) {                                                                 //      Which INS do we want ?
                    case INS_GetChallenge:          DoGetChallenge(apdu);           break;          //      ..
                    case INS_ExternalAuthenticate:  DoExternalAuthenticate(apdu);   break;          //      ..
                    case INS_InternalAuthenticate:  DoInternalAuthenticate(apdu);   break;          //      ..
                    case INS_Select:                DoSelect(apdu);                 break;          //          supported
                    case INS_Verify:                DoVerify(apdu);                 break;          //      ..
                    case INS_ReadBinary:            DoReadBinary(apdu, false);      break;          //      ..
                    case INS_UpdateBinary:          DoUpdateBinary(apdu, false);    break;          //      ..
                    default:                                                                        //      all others
                        ApduException.Throw(Apdu.SW.INS_NOT_SUPPORTED);                             //          unrecognised
                }                                                                                   //
            }
            else if (apdu.Cla == (byte)(0x04)) {                                                    // CLA 04
                switch (apdu.Ins) {                                                                 //      Which INS do we want ?
                    case INS_ReadBinary:            DoReadBinary(apdu, true);       break;          //      ..
                    case INS_UpdateBinary:          DoUpdateBinary(apdu, true);     break;          //      ..
                    default:                                                                        //      all others
                        ApduException.Throw(Apdu.SW.INS_NOT_SUPPORTED);                             //          unrecognised
                }                                                                                   //
            }
            else {                                                                                  // CLA = nothing to do with us
                ApduException.Throw(Apdu.SW.CLA_NOT_SUPPORTED);                                     //     unrecognised
            }
        }
        catch (Apdu.ExitException e) {                                                              // All handler responses caught here
            throw e;                                                                                // rethrow so that VCard can deliver the reply.
        }
        catch (Exception e) {                                                                       // All others caught here
            Log.d(TAG, "Dispatch: " + e.getMessage());
            ApduException.Throw(Apdu.SW.UNKNOWN);
        }
    }


    // ##########################################################################
    // #  Function: DoSelect
    // #        File selection manager.
    // #
    // #  Returns:
    // #        via ApduException.Throw
    // #
    // #  See Also:
    // #
    // ##########################################################################
    private void DoSelect(Apdu apdu) throws Apdu.ExitException, VCardIntegrityException {           // *** DoSelect
        Log.d(TAG, "DoSelect");
        short sFid;											            							//
        short sRoot = getShort(baITSOPath, 0);                                                      // the root DF: the FCI's C7 path

        boolean fNoData = (apdu.apduCase == Apdu.ApduCase.One) || (apdu.apduCase == Apdu.ApduCase.Two);
        boolean fData   = (apdu.apduCase == Apdu.ApduCase.Three) || (apdu.apduCase == Apdu.ApduCase.Four);
        if ((apdu.P1 == 0x03) ? !fNoData : !fData) {                                                // short cases only: Parent carries no data (case 1 or 2),
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);                                              //      the rest carry an id (case 3, or 4 with an Le)
        }                                                                                           //

        switch (apdu.P1) {	                                										//
            case (byte)0x00:																        // 		### by FID
                if (apdu.Lc != 2) {										                            //			Must be length 2
                    ApduException.Throw(Apdu.SW.WRONG_LENGTH);							            //
                }																			        //
                sFid = getShort(apdu.baRxData, 0);                                                  //			Collect the FID

                if (((sFid == 0x0001) && (bDF != (byte)0xFF)) ||                                    //   		Fid is a sector EF but DF must be valis sector DF
                    ((sFid == 0x000F) && (bDF == (byte)0xFF))) {                                    //			Fid is EFparams EF but DF must be root
                        bEF = (byte)0x01;                                                           //				mark it as selected (there is only one file in each dir)
                        ApduException.Throw(Apdu.SW.NO_ERROR);                                      //				SW=0x9000
                }                                                                                   //			(before the root: a sector's 0001 is its EF, not the root DF)
                if ((sFid == 0x3F00) ||														        //			FID = MF
                    (sFid == sRoot)) {								    			        //			FID = ITSO Root dir by name
                        bDF       = (byte)0xFF;                                                     //				root dir
                        bEF       = (byte)0x00;                                                     //				no file
                        bVerified = (byte)0x00;                                                     //				no password
                        ApduException.Throw(Apdu.SW.NO_ERROR);                                      //				SW=0x9000
                }       																			//
                if ((apdu.baRxData[0] == 0x01) && 								                    //	    Fid = 0x01xx is a sector directory
                    ((apdu.baRxData[1] & 0xFF) < (shell.getS() & 0xFF))) {                          //			xx =0 ... S-1
                    if (apdu.baRxData[1] != bDF) {                                                  //				if we are changing directory ...
                        bDF       = apdu.baRxData[1];                                               //					sector dir
                        bEF       = (byte)0x00;                                                     //					no file
                        bVerified = (byte)0x00;                                                     //                  no password
                    }                                                                               //				regardless of change...
                    ApduException.Throw(Apdu.SW.NO_ERROR);		                                    //				SW=0x9000
                }                                                                                   //
                ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);							            //			Everything else is not found.

            case (byte)0x01:									        							// 		### by Child DF
                if (apdu.Lc != 2) {	                            									//			Must be length 2
                    ApduException.Throw(Apdu.SW.WRONG_LENGTH);							            //
                }                                                                                   //
                sFid = getShort(apdu.baRxData, 0);                                                  //			Collect the FID
                if ((bDF == (byte)0xFF) &&                                                          //			must be in root and
                    (apdu.baRxData[0] == 0x01) &&								                    //			DFs are 0x01xx and
                    ((apdu.baRxData[1] & 0xFF) < (shell.getS() & 0xFF))) {                          //			xx =0 ... S-1
                        bDF       = apdu.baRxData[1];                                               //				sector dir
                        bEF       = (byte)0x00;                                                     //				no file
                        bVerified = (byte)0x00;                                                     //				no password
                        ApduException.Throw(Apdu.SW.NO_ERROR);                                      //				SW=0x9000
                }                                                                                   //
                ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);                                        //			Everything else is not found.

            case (byte)0x02:																        // 		### Child EF
                if (apdu.Lc != 2) {										                            //			Must be length 2
                    ApduException.Throw(Apdu.SW.WRONG_LENGTH);							            //
                }																			        //
                sFid = getShort(apdu.baRxData, 0);                                                  //			Collect the FID
                if (((bDF == (byte)0xFF)   &&  (sFid == 0x000F)) ||                                 //			could be root/0x000F or
                    ((bDF != (byte)0xFF) &&  (sFid == 0x0001))) {                                 //			could be sector/0x0001
                        bEF = (byte)0x01;                                                           //				File Selected
                        ApduException.Throw(Apdu.SW.NO_ERROR);						                //				SW=0x9000
                }       																			//
                ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);							            //			Everything else is not found.

            case (byte)0x03:                                                                        // 		### Parent
                if (bDF != (byte)0xFF) {                                                            //			must be in a sector DF
                    bDF = (byte)0xFF;                                                               //				File Selected
                    bEF = (byte)0x00;                                                               //				no file
                    bVerified = (byte)0x00;                                                         //				no password RamVarArray[RAM_VERIFIED] = (byte)0x00;									//				no password
                    ApduException.Throw(Apdu.SW.NO_ERROR);                                          //				SW=0x9000
                }                                                                                   //
                ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);                                        //			Everything else is not found.

            case (byte)0x08:									                					//		### by Path
                if ((apdu.Lc == 0) || ((apdu.Lc & 1) == 1)) {                                       //			Must be even length
                    ApduException.Throw(Apdu.SW.WRONG_LENGTH);							            //
                }                                                                                   //
                sFid = getShort(apdu.baRxData, 0);                                                  //			Collect the Path. FID
                if ((apdu.Lc == 2) && (sFid == sRoot)) {                                            //			Len  2 & match root => select root
                    bDF       = (byte)0xFF;                                                         //				root dir
                    bEF       = (byte)0x00;	                                                        //				no file
                    bVerified = (byte)0x00;                                                         //				no password RamVarArray[RAM_VERIFIED] = (byte)0x00;									//				no password
                    ApduException.Throw(Apdu.SW.NO_ERROR);								            //				SW=0x9000
                }
                else if ((apdu.Lc == 4) && (sFid == sRoot))  {                                      //			Len 4 with first Dir == Root
                    sFid = getShort(apdu.baRxData, 2);                                              //
                    if (sFid == 0x000F) {                                                           //				? EF params?
                        bDF       = (byte)0xFF;                                                     //				root dir
                        bEF       = (byte)0x01;                                                     //				yes file
                        bVerified = (byte)0x00;                                                     //				no password RamVarArray[RAM_VERIFIED] = (byte)0x00;								//				no password
                        ApduException.Throw(Apdu.SW.NO_ERROR);							            //				SW=0x9000
                    }                                                                               //
                    if ((apdu.baRxData[2] == 1) &&                                                  //				? DF Sector
                        ((apdu.baRxData[3] & 0xFF) < (shell.getS() & 0xFF))) {                      //
                        if (bDF != apdu.baRxData[3]) {                                              //					?Changing
                            bDF = apdu.baRxData[3];                                                 //						root dir
                            bEF = (byte)0x00;                                                       //						no file
                            bVerified = (byte)0x00;                                                 //						no password RamVarArray[RAM_VERIFIED] = (byte)0x00;							//						no password
                        }                                                                           //
                        ApduException.Throw(Apdu.SW.NO_ERROR);                                      //					SW=0x9000
                    }                                                                               //
                    ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);						            //				Everything else is not found.
                }
                else if ((apdu.Lc == 6) && (sFid == sRoot)       &&                                 //			Len 6 with first Dir == Root
                        (apdu.baRxData[2] == 1)                  &&                                 //			and DF Sector
                        ((apdu.baRxData[3] & 0xFF) < (shell.getS() & 0xFF))	     &&                 //
                        (apdu.baRxData[4] == 0)                  &&                                 //			and EF Sector
                        (apdu.baRxData[5] == 1)) {                                                  //
                            if (bDF != apdu.baRxData[3]) {                                          //					?Changing
                                bDF = apdu.baRxData[3];                                             //						root dir
                                bVerified = (byte)0x00;                                             //						no passwordRamVarArray[RAM_VERIFIED] = (byte)0x00;							//						no password
                            }                                                                       //
                            bEF = (byte)0x01;                                                       //					yes file
                            ApduException.Throw(Apdu.SW.NO_ERROR);                                  //					SW=0x9000
                }                                                                                   //
                else {                                                                              //
                    ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);						            //				Everything else is not found.
                }                                                                                   //

            default:																		        //		### anything else
                ApduException.Throw(Apdu.SW.INCORRECT_P1P2);							            //
        }																				            //
    }




    // ##########################################################################
    // #  Function: setVelocity
    // #        The authentication velocity count is non-volatile, as on a JavaCard:
    // #        it must survive a reselect, or an attacker reselects before each try.
    // #        It is held per card in this process's memory (mapVelocity), which a
    // #        reselect does not clear, and saved in the image lazily: with the
    // #        next update, or at the end of the session (SessionEnd).
    // ##########################################################################
    private void setVelocity(int iCount) {
        if (iCount == iAuthVelocityChecker) { return; }                                             // no change, nothing to save
        iAuthVelocityChecker = iCount;                                                              //
        synchronized (mapVelocity) { mapVelocity.put(getCardId(), iCount); }                        // survives the reselect
        fVelocityDirty = true;                                                                      // the image is behind
    }

    // ========================================
    // SessionEnd()
    //      The reader has gone: save the velocity
    //      count if it changed since the image was
    //      last saved. Only the session's own card
    //      instance should call this.
    // ========================================
    @Override
    public void SessionEnd() {
        if (!fVelocityDirty) { return; }                                                            //
        try {                                                                                       //
            ImageSave();                                                                            // the count is in the image now
        } catch (VirtualCardException e) {                                                          // not fatal: the count is still held in
            Log.e(TAG, "SessionEnd: velocity count not saved", e);                                  //      memory, and the next save takes it
        }
    }

    // ##########################################################################
    // #  Function: AuthDelay
    // #        Sleep iAUTH_DELAY_STEP milli-seconds per count, but no more than
    // #        iLimit milli-seconds.
    // #
    // #  Returns:
    // #        the milli-seconds actually slept
    // ##########################################################################
    private static int AuthDelay(int iCount, int iLimit) {
        int iSleep = Math.max(0, Math.min(iCount * iAUTH_DELAY_STEP, iLimit));                      // the counts stop at 0x7FFF: no overflow
        SystemClock.sleep(iSleep);                                                                  //
        return iSleep;                                                                              //
    }

    // ##########################################################################
    // #  Function: DoGetChallenge
    // #        Initiate Mutual Authentication
    // #
    // #  Returns:
    // #        via ApduException.Throw
    // #
    // #  See Also:
    // #
    // ##########################################################################
    private void DoGetChallenge(Apdu apdu) throws Apdu.ExitException, VCardIntegrityException {           // *** DoGetChallenge
        Log.d(TAG, "DoGetChallenge");
        int iDelayLeft = iMAX_AUTH_DELAY;                                                           // the delays block the main thread, so keep them short

        if ((bAuth != AUTH_STATE_CLEAR) && 				                            				// only once per application select.
            (bAuth != AUTH_STATE_COMPLETE)) {	                            						// or, the last attempt was part of a complete MA cycle.
            //ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);			            	// Ideally we should say no but sloppy POST implementations don't like secure cards!
            iDelayLeft -= AuthDelay(iChallengeCount, iDelayLeft);                                   // Delay 10 ms per challenge this select
        }
        else {																			            // First MA cycle or last one was complete.
            iChallengeCount = 0;									                             	//
        }			            																	//

        if (iChallengeCount < 0x7FFF) {							                                	// Only cleared when applet is reselected. or complete MA
            iChallengeCount++;										                             	//
        }																				            //

        if ((apdu.P1 != 0) || (apdu.P2 != 0)) {                										// The usual pedantry with P1/P2
            ApduException.Throw(Apdu.SW.INCORRECT_P1P2);                 							//
        }																              				//

        if ((apdu.apduCase != Apdu.ApduCase.Two) || (apdu.Le != 8)) {                               // case 2, and the outgoing length must be 8
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);		                 						//
        }

        Log.d(TAG, "DoGetChallenge: velocity " + iAuthVelocityChecker + ", challenges " + iChallengeCount);
        AuthDelay(iAuthVelocityChecker, iDelayLeft);                                                // Delay before performing the comparison (hopefully zero most of the time)

        if (iAuthVelocityChecker < 0x7FFF) {						            					// Usual behaviour to slow down a challenge attack
            setVelocity(iAuthVelocityChecker + 1);												            		// will be cleared only after a successful MA.
        }

        bAuth = AUTH_STATE_CHALLENGE;						                            			//
        Rng.nextBytes(baChallenge);                     							                // create the Random challenge data

        // Debug code saved for quick future inclusion
        // baChallenge[0] = (byte)0x11;
        // baChallenge[1] = (byte)0x22;
        // baChallenge[2] = (byte)0x33;
        // baChallenge[3] = (byte)0x44;
        // baChallenge[4] = (byte)0x55;
        // baChallenge[5] = (byte)0x66;
        // baChallenge[6] = (byte)0x77;
        // baChallenge[7] = (byte)0x88;

        ApduException.Throw(baChallenge, Apdu.SW.NO_ERROR);						     				// End with an OK
    }






    // ##########################################################################
    // #  Function: DoExternalAuthenticate
    // #        Mutual Authentication part 2
    // #
    // #  Returns:
    // #        via ApduException.Throw
    // #
    // #  See Also:
    // #
    // ##########################################################################
    private void DoExternalAuthenticate(Apdu apdu) throws Apdu.ExitException, VCardIntegrityException {           // *** DoExternalAuthenticate
        Log.d(TAG, "DoExternalAuthenticate");

        if (apdu.apduCase != Apdu.ApduCase.Three) {                                                 // case 3: the answer in, nothing out
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);                                              //
        }                                                                                           //

        if ((bAuth & (AUTH_STATE_CHALLENGE+AUTH_STATE_EXTERNAL)) != AUTH_STATE_CHALLENGE) {		    // must have challenge but not external
            ApduException.Throw(Apdu.SW.CONDITIONS_NOT_SATISFIED);									//
        }																							//

        if ((apdu.P1 != bC1_P1) || (apdu.P2 != bC1_P2ext)) {				             			// The usual pedantry with P1/P2
            ApduException.Throw(Apdu.SW.INCORRECT_P1P2);											//
        }																							//

        if (apdu.Lc != 8) {					         												// Length of incoming must be 8
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);												//
        }																							//

        bAuth |= AUTH_STATE_EXTERNAL;											    				// Remember that we have tried during this session.

        byte[] baExpected = DesEncrypt(DesKeyA, baChallenge);										// Enc our Challenge

        if ((baExpected != null) && MessageDigest.isEqual(baExpected, apdu.baRxData))  {		    // Compare with offered data
            if (bAuth == AUTH_STATE_COMPLETE) {		     											// OK.
                setVelocity(0);															//		if MA is now complete kill the delays.
            }																						//
            ApduException.Throw(Apdu.SW.NO_ERROR);													//
        }																							//

        bAuth = AUTH_STATE_FAILED;						    										// This will stop all MA activity until after reselection.
        ApduException.Throw(Apdu.SW.SECURITY_STATUS_NOT_SATISFIED);									//

    }



    // ##########################################################################
    // #  Function: DoInternalAuthenticate
    // #        Mutual Authentication part 3
    // #
    // #  Returns:
    // #        via ApduException.Throw
    // #
    // #  See Also:
    // #
    // ##########################################################################
    private void DoInternalAuthenticate(Apdu apdu) throws Apdu.ExitException, VCardIntegrityException {           // *** DoInternalAuthenticate
        Log.d(TAG, "DoInternalAuthenticate");

        if ((apdu.apduCase != Apdu.ApduCase.Four) ||                                                // case 4: the challenge in, the reply out
            ((apdu.Le != 8) && !apdu.fAsMuchAsWeHave)) {                                            //      Le 08, or 00 for 'all of it'
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);                                              //
        }                                                                                           //

        if ((bAuth & (AUTH_STATE_CHALLENGE+AUTH_STATE_INTERNAL)) != AUTH_STATE_CHALLENGE) {		    // must have challenge but not internal
            ApduException.Throw(Apdu.SW.CONDITIONS_NOT_SATISFIED);									//
        }																							//

        if ((apdu.P1 != bC1_P1) || (apdu.P2 != bC1_P2int)) {						                // The usual pedantry with P1/P2)
            ApduException.Throw(Apdu.SW.INCORRECT_P1P2);											//
        }																							//

        if (apdu.Lc != 8) {	         																// Length of incomming must be 8
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);												//
        }																							//

        bAuth |= AUTH_STATE_INTERNAL;			    												// Remember that we have tried during this session.

        SessionKeyClear();                                                                          // any earlier session's key goes first

        byte[] baKeyInput = new byte[16];                                                           // input data for session key creation
        System.arraycopy(baChallenge,   4, baKeyInput,  0, 4);            						    //      c4c5c6c7
        System.arraycopy(apdu.baRxData, 4, baKeyInput,  4, 4);                                      //              d4d5d6d7
        System.arraycopy(baChallenge,   0, baKeyInput,  8, 4);			      		     		    //                      c0c1c2c3
        System.arraycopy(apdu.baRxData, 0, baKeyInput, 12, 4);				     		            //                              d0d1d2d3
        baSessionKey = DesEncrypt(DesKeyB, baKeyInput);	        						            // session key = KeyB CBC encrypted (no pad)
        Scrub(baKeyInput);                                                                          //

        byte[] baResp = DesEncrypt(DesKeyB, Arrays.copyOf(apdu.baRxData, 8));                       // Calculate our reply: the POST's challenge, KeyB encrypted

        if (baSessionKey != null) {                                                                 //
            SessionKey = ConstructDesKey(baSessionKey);                                             // 16 bytes: a double length triple DES key
        }                                                                                           //
        Scrub(baSessionKey);                                            							// the key object has it now
        baSessionKey = null;                                                                        //

        if ((SessionKey == null) || (baResp == null)) {                                             // crypto failure (logged by DesEncrypt / ConstructDesKey)
            SessionKeyClear();                                                                      //
            bAuth = AUTH_STATE_FAILED;                                                              //      stop all MA activity until after reselection
            ApduException.Throw(Apdu.SW.SECURITY_STATUS_NOT_SATISFIED);                             //
        }                                                                                           //

        if (bAuth == AUTH_STATE_COMPLETE) {			    											// OK.
            setVelocity(0);																//		if MA is now complete kill the delays.
        }																							//
        ApduException.Throw(baResp, Apdu.SW.NO_ERROR);												//
    }


    // ##########################################################################
    // #  Function: DoReadBinary
    // #        Read file contents
    // #
    // #  Returns:
    // #        via ApduException.Throw
    // #
    // #  See Also:
    // #
    // ##########################################################################
    private void DoReadBinary(Apdu apdu, boolean fSecure) throws Apdu.ExitException, VCardIntegrityException {           // *** DoReadBinary
        Log.d(TAG, "DoReadBinary");

        if (apdu.apduCase != Apdu.ApduCase.Two) {                                                   // READ BINARY is case 2: Le, no data
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);                                              //
        }                                                                                           //

        byte[] baFile   = null;                                                                     //
        int    iOffset  = 0;                                                                        //
        int    iLength;                                                                             //
        int    iMacSize = (fSecure) ? iMAC_SIZE : 0;                                                //

        if (fSecure && (bAuth != AUTH_STATE_COMPLETE)) {                                            // if Secured then we need to be fully authenticated.
            ApduException.Throw(Apdu.SW.CONDITIONS_NOT_SATISFIED);                                  //
        }                                                                                           //

        int iP1 = apdu.P1 & 0xFF;                                                                   //
        switch (iP1 & 0xC0) {                                                                       //
            case 0xC0:                                                                              //  P1 = 11xx-xxxx, illegal
                ApduException.Throw(Apdu.SW.INCORRECT_P1P2);                                        //
                return;                                                                             //

            case 0x00:                                                                              //  P1 = 0xxx-xxxx, 15 bit offset in the selected EF
            case 0x40:                                                                              //
                if (bEF == 0) {                                                                     //      but it needs a selected file.
                    ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);                                    //
                }                                                                                   //
                baFile  = (bDF == (byte)0xFF) ? baEfParams : aSector[bDF & 0xFF].baData;            //      root: EF params, else the sector's EF
                iOffset = ((iP1 & 0x7F) << 8) | (apdu.P2 & 0xFF);                                   //
                break;                                                                              //

            case 0x80:                                                                              //  P1 = 100s-ssss, SFI in the current DF
                if ((bDF == (byte)0xFF) && (iP1 == (0x80 | 0x0F))) {                                //      root and EF params SFI
                    baFile = baEfParams;                                                            //
                }                                                                                   //
                else if ((bDF != (byte)0xFF) && (iP1 == (0x80 | bC3_Sfid))) {                       //      sector DF and sector SFI
                    baFile = aSector[bDF & 0xFF].baData;                                            //
                }                                                                                   //
                else {                                                                              //
                    ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);                                    //      everything else is not found.
                }                                                                                   //
                bEF     = (byte)0x01;                                                               //      ISO: a read by SFI makes the EF current
                iOffset = apdu.P2 & 0xFF;                                                           //
                break;                                                                              //
        }

        if (baFile == null) {                                                                       // Shouldn't be possible but
            ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);                                            //      fail-safe and keep the compiler happy
            return;                                                                                 //
        }                                                                                           //

        if (iOffset >= baFile.length) {                                                            // the offset must leave data to deliver
            ApduException.Throw(Apdu.SW.WRONG_P1P2);                                                //      6B00
        }                                                                                           //

        if (apdu.fAsMuchAsWeHave) {                                                                 // Le = 00: the rest of the file
            iLength = Math.min(baFile.length - iOffset, 256 - iMacSize);                            //      but no more than 256 with the MAC
        }                                                                                           //
        else {                                                                                      // Le = xx: exactly xx
            iLength = apdu.Le;                                                                      //
            if ((iOffset + iLength > baFile.length) ||                                              //      it must all be in the file
                (iLength + iMacSize > 256)) {                                                       //      and leave room for the MAC
                ApduException.Throw(Apdu.SW.WRONG_LENGTH);                                          //
            }                                                                                       //
        }                                                                                           //

        // now we know baFile, iOffset & iLength and they are all good/safe values.
        byte[] baDeliverable = new byte[iLength + iMacSize];                                        //
        System.arraycopy(baFile, iOffset, baDeliverable, 0, iLength);                               //
        if (fSecure) {                                                                              // optional MAC
            byte[] baMac = MacSign(baFile, iOffset, iLength);                                       //      MAC the data delivered
            System.arraycopy(baMac, 0, baDeliverable, iLength, iMacSize);                           //      and append it
        }                                                                                           //
        ApduException.Throw(baDeliverable, Apdu.SW.NO_ERROR);										// End with an OK
    }



    // ##########################################################################
    // #  Function: DoUpdateBinary
    // #        Write file contents
    // #
    // #  Returns:
    // #        via ApduException.Throw
    // #
    // #  See Also:
    // #
    // ##########################################################################
    private void DoUpdateBinary(Apdu apdu, boolean fSecure) throws Apdu.ExitException, VCardIntegrityException {           // *** DoUpdateBinary
        Log.d(TAG, "DoUpdateBinary");

        if (!fSecure) {                                                                             // writes need secure messaging (CLA 04):
            ApduException.Throw(Apdu.SW.SECURITY_STATUS_NOT_SATISFIED);                             //      a clear (CLA 00) update always fails
        }                                                                                           //

        if (apdu.apduCase != Apdu.ApduCase.Three) {                                                 // UPDATE BINARY is case 3: data in, nothing out
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);                                              //
        }                                                                                           //

        byte[] baFile   = null;                                                                     //
        int    iOffset  = 0;                                                                        //
        int    iMacSize = (fSecure) ? iMAC_SIZE : 0;                                                //

        if (fSecure && (bAuth != AUTH_STATE_COMPLETE)) {                                            // if Secured then we need to be fully authenticated.
            ApduException.Throw(Apdu.SW.CONDITIONS_NOT_SATISFIED);                                  //
        }                                                                                           //

        int iP1 = apdu.P1 & 0xFF;                                                                   //
        switch (iP1 & 0xC0) {                                                                       //
            case 0xC0:                                                                              //  P1 = 11xx-xxxx, illegal
                ApduException.Throw(Apdu.SW.INCORRECT_P1P2);                                        //
                return;                                                                             //

            case 0x00:                                                                              //  P1 = 0xxx-xxxx, 15 bit offset in the selected EF
            case 0x40:                                                                              //
                if (bEF == 0) {                                                                     //      but it needs a selected file.
                    ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);                                    //
                }                                                                                   //
                baFile  = (bDF == (byte)0xFF) ? baEfParams : aSector[bDF & 0xFF].baData;            //      root: EF params, else the sector's EF
                iOffset = ((iP1 & 0x7F) << 8) | (apdu.P2 & 0xFF);                                   //
                break;                                                                              //

            case 0x80:                                                                              //  P1 = 100s-ssss, SFI in the current DF
                if ((bDF == (byte)0xFF) && (iP1 == (0x80 | 0x0F))) {                                //      root and EF params SFI
                    baFile = baEfParams;                                                            //
                }                                                                                   //
                else if ((bDF != (byte)0xFF) && (iP1 == (0x80 | bC3_Sfid))) {                       //      sector DF and sector SFI
                    baFile = aSector[bDF & 0xFF].baData;                                            //
                }                                                                                   //
                else {                                                                              //
                    ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);                                    //      everything else is not found.
                }                                                                                   //
                bEF     = (byte)0x01;                                                               //      ISO: an SFI makes the EF current
                iOffset = apdu.P2 & 0xFF;                                                           //
                break;                                                                              //
        }

        if (baFile == null) {                                                                       // Shouldn't be possible but
            ApduException.Throw(Apdu.SW.FILE_NOT_FOUND);                                            //      fail-safe and keep the compiler happy
            return;                                                                                 //
        }                                                                                           //

        if (iOffset >= baFile.length) {                                                             // the offset must be inside the file
            ApduException.Throw(Apdu.SW.WRONG_P1P2);                                                //      6B00
        }                                                                                           //

        if (apdu.Lc <= iMacSize) {                                                                  // Lc 0 (clear) or 0..8 (secure): no data delivered
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);                                              //
        }                                                                                           //

        int iLength = apdu.Lc - iMacSize;                                                           // the data is the volume less the MAC
        if (iOffset + iLength > baFile.length) {                                                    // it must all fit in the file
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);                                              //
        }                                                                                           //

        // now we know baFile, iOffset & iLength and they are all good/safe values.

        // check we have write password permission.
        if (bVerified != (byte)0x01) {                                                              // Password test should have been passed.
            ApduException.Throw(Apdu.SW.CONDITIONS_NOT_SATISFIED);                                  //
        }                                                                                           //

        if (fSecure) {                                                                              // If SM active
            if (!MacVerify(apdu.baRxData, 0, iLength, apdu.baRxData, iLength)) {                    //
                bAuth = AUTH_STATE_FAILED;                                                          //      invalidate the SM session
                SessionKeyClear();                                                                  //      and drop its key
                ApduException.Throw(Apdu.SW.SECURITY_STATUS_NOT_SATISFIED);                         //
            }                                                                                       //
        }                                                                                           //

        byte[] baOld = Arrays.copyOfRange(baFile, iOffset, iOffset + iLength);                      // kept in case the save fails
        System.arraycopy(apdu.baRxData, 0, baFile, iOffset, iLength);                               // If we get this far we can write the data
        try {                                                                                       //      and make it permanent: each update is
            ImageSave();                                                                            //      a complete transaction, saved as it lands
        }                                                                                           //      (the A/B image files cover a tear).
        catch (VirtualCardException e) {                                                            // Not saved:
            System.arraycopy(baOld, 0, baFile, iOffset, iLength);                                   //      the card keeps what it had,
            Log.e(TAG, "DoUpdateBinary: image save failed", e);                                     //
            ApduException.Throw(Apdu.SW.UNKNOWN);                                                   //      and the reader is told it failed.
        }                                                                                           //
        ApduException.Throw(Apdu.SW.NO_ERROR);                                                      // yee ha!
    }

    // ##########################################################################
    // #  Function: DoVerify
    // #        Present the File write password
    // #
    // #  Returns:
    // #        via ApduException.Throw
    // #
    // #  See Also:
    // #
    // ##########################################################################
    private void DoVerify(Apdu apdu) throws Apdu.ExitException, VCardIntegrityException {           // *** DoVerify
        Log.d(TAG, "DoVerify");

        if (apdu.apduCase != Apdu.ApduCase.Three) {                                                 // case 3: the password in, nothing out
            bVerified = 0;                                                                          //      (any permission is revoked, as below)
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);                                              //
        }                                                                                           //
        bVerified = 0;           																	// revoke permission if it already existed. (just to be mean!)

        if (bDF < 1 || shell.getS() <= bDF) {                          								// Must be in a sector DF and not permitting one.
            ApduException.Throw(Apdu.SW.FILE_INVALID);												//
        }																							//

        if (nC2_P1P2_Verify != makeShort((byte)apdu.P1, (byte)apdu.P2)) {	     					// Dumb but expected pedantry.
            ApduException.Throw(Apdu.SW.INCORRECT_P1P2);											//
        }																							//

        if (apdu.Lc != 8) {							                								// Length of incoming must be 8
            ApduException.Throw(Apdu.SW.WRONG_LENGTH);												//
        }																							//

        Log.d(TAG, "DoVerify: failures " + iVerifyFailures);
        AuthDelay(iVerifyFailures, iMAX_AUTH_DELAY);                                                // Hold-off: 10 ms per consecutive failure

        if (MessageDigest.isEqual(aSector[bDF].baPwd, apdu.baRxData)) {                             // constant time compare
            bVerified = 1;          																//		remember success.
            iVerifyFailures = 0;                                                                    //      and kill the hold-off
            ApduException.Throw(Apdu.SW.NO_ERROR);													//		go home happy
        }

        if (iVerifyFailures < 0x7FFF) {                                                             // one more failure
            iVerifyFailures++;                                                                      //
        }                                                                                           //
        ApduException.Throw(Apdu.SW.SECURITY_STATUS_NOT_SATISFIED);									// Failure.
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


    // =================================================================================================  Helper functions

    private static final int iMAC_SIZE = 8;

    // ##########################################################################
    // #  Function: DesEncrypt
    // #        Encrypt whole 8 byte blocks with Cip: triple DES, CBC from a zero IV.
    // #        For a single block that is plain ECB, as JavaCard's ALG_DES_ECB_NOPAD / CBC_NOPAD.
    // #
    // #  Returns:
    // #        the cipher text, or null if there is no key, the data is not whole blocks,
    // #        or the crypto fails.
    // ##########################################################################
    private byte[] DesEncrypt(SecretKey key, byte[] baData) {
        if ((key == null) || (baData == null) || ((baData.length % 8) != 0)) {                      //
            Log.e(TAG, "DesEncrypt: no key, or not whole blocks");                                  //
            return null;                                                                            //
        }
        try {
            Cip.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(new byte[8]));                   //
            return Cip.doFinal(baData);                                                             //
        } catch (GeneralSecurityException e) {
            Log.e(TAG, "DesEncrypt: ", e);
            return null;
        }
    }

    // ##########################################################################
    // #  Function: SessionKeyClear
    // #        End the session key, as JavaCard's clearKey() would:
    // #        wipe the raw bytes, re-key Sig with zeros to overwrite its key schedule,
    // #        and drop the key object (it can't be wiped itself, see VCard.Destroy).
    // ##########################################################################
    private void SessionKeyClear() {
        Scrub(baSessionKey);                                                                        // the raw bytes
        baSessionKey = null;                                                                        //
        SecretKeySpec   zeroKey = new SecretKeySpec(new byte[24], "DESede");                        // Sig's & Cip's copies of the key schedule
        IvParameterSpec zeroIv  = new IvParameterSpec(new byte[iMAC_SIZE]);                         //
        for (Cipher cipher : new Cipher[] { Sig, Cip }) {                                           //
            try {                                                                                   //
                cipher.init(Cipher.ENCRYPT_MODE, zeroKey, zeroIv);                                  //
            } catch (GeneralSecurityException | RuntimeException e) {                               // a provider may refuse an all-zero (weak) key:
                Log.e(TAG, "SessionKeyClear: ", e);                                                 //      log it, the key is dropped anyway
            }                                                                                       //
        }
        SessionKey = Destroy(SessionKey);                                                           // the key object
    }

    // ##########################################################################
    // #  Function: MacSign / MacVerify
    // #        DES MAC with the session key: JavaCard's ALG_DES_MAC8_ISO9797_M1.
    // #        The data is padded with zeros to a whole number of 8 byte blocks
    // #        (ISO 9797-1 method 1: none if already whole, one block if empty),
    // #        triple DES CBC encrypted with a zero IV, and the MAC is the last block.
    // #
    // #  Returns:
    // #        MacSign: the 8 byte MAC. MacVerify: true if the MAC matches.
    // #        No session key, or a crypto failure: SECURITY_STATUS_NOT_SATISFIED via ApduException.Throw
    // #
    // ##########################################################################
    private byte[] MacSign(byte[] baData, int iOffset, int iLength) throws Apdu.ExitException {
        if (SessionKey == null) {                                                                   // no authenticated session
            ApduException.Throw(Apdu.SW.SECURITY_STATUS_NOT_SATISFIED);                             //
            return null;                                                                            //      keep the compiler happy
        }
        int    iPadded  = Math.max(iMAC_SIZE, ((iLength + iMAC_SIZE - 1) / iMAC_SIZE) * iMAC_SIZE);  // M1: zeros up to the block size
        byte[] baPadded = new byte[iPadded];                                                        //
        System.arraycopy(baData, iOffset, baPadded, 0, iLength);                                    //
        try {
            Sig.init(Cipher.ENCRYPT_MODE, SessionKey, new IvParameterSpec(new byte[iMAC_SIZE]));    // CBC from a zero IV
            byte[] baCipher = Sig.doFinal(baPadded);                                                //
            return Arrays.copyOfRange(baCipher, iPadded - iMAC_SIZE, iPadded);                      // the MAC is the last block
        } catch (GeneralSecurityException e) {
            Log.e(TAG, "MacSign: ", e);
            ApduException.Throw(Apdu.SW.SECURITY_STATUS_NOT_SATISFIED);                             //
            return null;                                                                            //
        } finally {
            Scrub(baPadded);                                                                        // it holds a copy of the data
        }
    }

    private boolean MacVerify(byte[] baData, int iOffset, int iLength, byte[] baMac, int iMacOffset) throws Apdu.ExitException {
        if (baMac.length < iMacOffset + iMAC_SIZE) {                                                // no room for a whole MAC
            return false;                                                                           //
        }
        byte[] baExpected = MacSign(baData, iOffset, iLength);                                      //
        return MessageDigest.isEqual(baExpected,                                                    // constant time compare
                Arrays.copyOfRange(baMac, iMacOffset, iMacOffset + iMAC_SIZE));
    }





}
