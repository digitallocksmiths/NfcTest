package com.digitallocksmiths.ItsoHce;

import android.nfc.cardemulation.HostApduService;
import android.os.Bundle;
import android.util.Log;

import java.io.File;
import java.util.Objects;

public class CardEmulationService extends HostApduService {
    private static final String TAG = "MyHostApduService";


    private VCard vcard;                                                                            // Card image loaded on create.
    private boolean fPlatformRefused = false;                                                       // no TEE on this phone: no card is ever presented


    // =============================================================================================
    // Session listener
    //      lets the GUI see reader sessions start and end. The service and the GUI share
    //      one process, so a static reference is enough. Callbacks come on the main thread,
    //      where Android calls the service; there is at most one listener.
    //
    public interface SessionListener {
        void SessionStart(String szCardId);                                                         // a SELECT loaded this card
        void SessionEnd(int iReason);                                                               // HostApduService.DEACTIVATION_LINK_LOSS or _DESELECTED
    }

    private static volatile SessionListener sessionListener;

    public static void setSessionListener(SessionListener listener) {                               // null to stop listening
        sessionListener = listener;
    }

    // Session state, for a GUI that was not listening when a session started or ended
    // (it was in the background, or being rebuilt after a rotation): it asks on resume.
    private static volatile String szSessionCardId;                                                 // the card a reader has now; null: no session
    private static volatile int    iSessionsEnded;                                                  // sessions ended since the process started

    public static String getSessionCardId() { return szSessionCardId; }
    public static int    getSessionsEnded() { return iSessionsEnded;  }


    // =============================================================================================
    // File helpers
    //
    private String getAppPrivateDirectory() {
        return getFilesDir().getPath();
    }                                         // this is where secret files are stored.

    private String getAppPublicDirectory() {
        return Objects.requireNonNull(getExternalFilesDir(null)).getPath();
    }     // this is where the json profiles are stored.

    private String getImageDirectory() {
        return getAppPrivateDirectory() + File.separator + "Image";
    }             // this is where the images are stored.


    @Override
    public void onCreate() {                                                                        // create service
        super.onCreate();
        Log.d(TAG, "Service created");
        try {
            VCard.Initialize(getImageDirectory());                                                  // set up the classes NVM (once only)
        } catch (VCard.InsecurePlatformException e) {                                               // no TEE: stay up, but refuse every APDU
            Log.d(TAG, "Service refused: " + e.getMessage());
            fPlatformRefused = true;
        } catch (VCard.VirtualCardException e) {
            throw new RuntimeException(e);
        }
    }

    @Override
    public void onDeactivated(int reason) {                                                         // link loss (field off) or deselect
        Log.d(TAG, "Service deactivated: " + reason);
        if (vcard != null) {                                                                        // end of session:
            vcard.SessionEnd();                                                                     //      save anything held back (e.g. CMD2's velocity count)
            vcard.Dispose();                                                                        //      scrub the secrets
            vcard = null;                                                                           //      drop the image so the next SELECT reloads it
        }
        szSessionCardId = null;
        iSessionsEnded++;                                                                           // only the main thread writes it
        SessionListener listener = sessionListener;
        if (listener != null) listener.SessionEnd(reason);
    }

    @Override
    public void onDestroy() {                                                                       // destroy service
        super.onDestroy();
        Log.d(TAG, "Service destroyed");
    }



    @Override
    public byte[] processCommandApdu(byte[] commandApdu, Bundle extras) {                           // process command

        Log.d(TAG, "Received APDU: " + VCard.bytesToHex(commandApdu));
        byte[] baResponse;// = null;

        Apdu apdu = new Apdu(commandApdu);                                                          // apdu checking has been left to the dispatcher
                                                                                                    // in case it caters for dodgy data itself.
        if (fPlatformRefused) {                                                                     // no TEE: refuse everything, SELECT included
            baResponse = Apdu.BuildResponse(Apdu.SW.CONDITIONS_NOT_SATISFIED);
        }
        else if (apdu.apduCase != Apdu.ApduCase.Malformed &&
            apdu.Cla ==  0x00 &&                                                                    // Check if it's a SELECT AID command
            apdu.Ins ==  0xA4 &&
            apdu.P1  ==  0x04 &&
            apdu.P2  ==  0x00 &&
            apdu.Lc >  0) {
            Log.d(TAG, "SELECT AID detected");

            try {                                                                                   // we're handling this before the VCard sees is so
                if (apdu.apduCase == Apdu.ApduCase.Malformed) {                                     // we need to check the integrity of the APDU
                    baResponse = Apdu.BuildResponse(Apdu.SW.UNKNOWN);
                }
                else if (vcard != null) {                                                           // a (re)select is a warm reset:
                        vcard.Dispose();                                                            //      scrub the current image
                        vcard = null;
                }
                vcard = VCard.FactoryImageLoad(VCard.getActiveCardId());                            //      reload the active card's image
                vcard.Reset();                                                                      //      and clear the 'RAM' variables
                byte[] baFci    = vcard.Select(apdu.baRxData);                                      // Do the selection and get the FCI in response.
                baResponse =  Apdu.BuildResponse(baFci, Apdu.SW.NO_ERROR);                          // return it with the happy message.
                szSessionCardId = vcard.getCardId();
                SessionListener listener = sessionListener;
                if (listener != null) listener.SessionStart(szSessionCardId);
            }
            catch (VCard.VirtualCardException e) {
                Log.d(TAG, "SELECT failed: " + e.getMessage());
                szSessionCardId = null;                                                             // no card for the reader now
                if (vcard != null) {                                                                // don't run on a half-loaded image
                    vcard.Dispose();
                    vcard = null;
                }
                baResponse =  Apdu.BuildResponse(Apdu.SW.APPLET_SELECT_FAILED);
            } catch (VCard.VCardIntegrityException e) {
                throw new RuntimeException(e);
            }
        }
        else if (vcard == null) {
            baResponse =  Apdu.BuildResponse(Apdu.SW.CLA_NOT_SUPPORTED);
        }
        else {
            try {
                vcard.Dispatch(apdu);                                                               // Dispatch and expect return via ApduExitException
                baResponse =  Apdu.BuildResponse(Apdu.SW.UNKNOWN);                                       // This should not happen.
            }
            catch (Apdu.ExitException e) {
                baResponse = e.getResponse();
            }
            catch (VCard.VCardIntegrityException e) {
                throw new RuntimeException(e);
            }

        }

        Log.d(TAG, "Response:      " + VCard.bytesToHex(baResponse));
        return baResponse;

    }

}