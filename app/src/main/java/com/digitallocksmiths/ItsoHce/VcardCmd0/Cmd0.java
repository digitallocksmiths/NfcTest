package com.digitallocksmiths.ItsoHce.VcardCmd0;

import java.util.ArrayList;
import java.util.List;
import android.util.Log;

import com.digitallocksmiths.ItsoHce.Apdu;
import com.digitallocksmiths.ItsoHce.VCard;

import org.json.JSONException;
import org.json.JSONObject;

import java.nio.ByteBuffer;


public class Cmd0 extends VCard {
    private static final String TAG = "Cmd0";

    private JSONObject szJsonCardImage = null;

    // CMD0 is the default so it brings its own shell; the others are given theirs.
    private static final byte[] baCmd0Shell = { 24, 1, 99, 53, -105, 0,  0,  0,
                                                 0, 0,  7,  0,    0, 0,  0,  0,
                                                 0, 0,  0,  0,    0, 0, 32, 54 };                   // FVC 0 shell

    // ========================================
    // Constructor
    //
    // ========================================
    public Cmd0() throws VCard.VirtualCardException {
        super(baCmd0Shell.clone());
        setName("CMD 0");
    }

    // ========================================
    // getImageSize()
    //    Return the size of the serialized image in bytes.
    // ========================================
    protected int      getImageSize() {                                                                // subclasses indicate their own storage volume requirements
        Log.d(TAG, "getImageSize");
        return 0;
    };

    // ========================================
    // ImageDeserialize()
    //      Make a new VCard from NVM store.
    // ========================================
    protected void     ImageDeserialize(ByteBuffer buffer) {                                        // subclasses populate their working variables here.
        Log.d(TAG, "ImageDeserialize");
        // ToDo: Read the files into the subclass's image variables.
    }

    // ========================================
    // ImageSerialize()
    //      Add this class's image variables
    //      to the buffer.
    // ========================================
    protected void     ImageSerialize(ByteBuffer buffer) {                                          // subclasses serialize their variables here.
        Log.d(TAG, "ImageSerialize");
        // ToDo: Serialize the image here.
    }

    // ========================================
    // JsonParse(JSONObject szJsonCardImage)
    //      populate the VCARD from the JSON
    //      input.
    // ========================================
    protected void     JsonParse(JSONObject jsonCardImage) throws JSONException, VirtualCardException {  // parse the JSON image into the CM Image.
        Log.d(TAG, "JsonParse");
        // ToDo: Read the Json image here.
    }

    // ========================================
    // JsonMerge(JSONObject jsonCardImage)
    //      merge an update into a stored card.
    // ========================================
    protected void     JsonMerge(JSONObject jsonCardImage) throws JSONException, VirtualCardException {
        Log.d(TAG, "JsonMerge");
        // ToDo: merge the Json update here.
    }

    // ========================================
    // JsonExport()
    //      Add the CM image to the JSON export.
    // ========================================
    protected void  JsonExport(JSONObject jsonCardImage) {                                          // Add data to the JSON object.
        Log.d(TAG, "JsonExport");
        // ToDo: create the Json file contents here.
    }


    // ========================================
    // Reset()
    //      clear/init working variables.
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
        // ToDo: Overwrite keys and other secrets here.
    }

    // ========================================
    // DeleteCheck()
    //      may this card's image be deleted?
    // ========================================
    public DeletePolicy DeleteCheck() {
        return DeletePolicy.OK;                                                                     // an unrecognised image: nothing worth keeping
    }

    // ========================================
    // Select()
    //      Construct and return the FCI
    // ========================================
    public byte[] Select(byte[] baAid) {                                                            // Card select
        Log.d(TAG, "Select");                                                                       // Build FCI
        // ToDo: Build the FCI here.
        return WrapAsFci(baAid, new byte[] { (byte)0xA5, 0x06, (byte)0x80, 1, 0, (byte)0x82, 1, 0});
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
