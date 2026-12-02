package com.digitallocksmiths.ItsoHce;

import android.content.ComponentName;
import android.content.res.XmlResourceParser;
import android.nfc.NfcAdapter;
import android.nfc.cardemulation.CardEmulation;
import android.os.Build;
import android.os.Bundle;
import android.text.method.ScrollingMovementMethod;
import android.util.Log;
import android.view.View;
import android.widget.TextView;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.digitallocksmiths.ItsoHce.VcardCmd0.Cmd0;
import com.github.angads25.filepicker.controller.DialogSelectionListener;
import com.github.angads25.filepicker.model.DialogConfigs;
import com.github.angads25.filepicker.model.DialogProperties;
import com.github.angads25.filepicker.view.FilePickerDialog;

import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserException;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public class MainActivity extends AppCompatActivity {

    private static final String TAG = "MyGui";

    public static String PACKAGE_NAME;

    public byte[] baShell;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        PACKAGE_NAME = getApplicationContext().getPackageName();

        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_main);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        findViewById(R.id.buttonImport).setOnClickListener(this::ImportButton);
        findViewById(R.id.buttonImportP7m).setOnClickListener(this::ImportP7mButton);
        findViewById(R.id.buttonExport).setOnClickListener(this::ExportButton);
        findViewById(R.id.buttonExportCert).setOnClickListener(this::ExportCertButton);
        findViewById(R.id.buttonCards).setOnClickListener(this::CardsButton);
        findViewById(R.id.buttonDelete).setOnClickListener(this::DeleteButton);
        findViewById(R.id.buttonClose).setOnClickListener(this::CloseButton);

        TextView tv = findViewById(R.id.txtquestion);
        tv.setMovementMethod(ScrollingMovementMethod.getInstance());
        tv.setMovementMethod(new ScrollingMovementMethod());

        List<String> aids = GetDeclaredAids();

        boolean bRestored = savedInstanceState != null && savedInstanceState.containsKey(LOG_TEXT_KEY);
        if (bRestored) {                                                                                // recreated (e.g. rotation): put the log back
            tv.setText(savedInstanceState.getCharSequence(LOG_TEXT_KEY));
            tv.post(() -> Print(""));                                                                   // scroll to the end once laid out
        } else {
            tv.append("NFC HCE Service is active.\n");
            tv.append("AID: ");
            if (aids.isEmpty()) { tv.append("none"); }
            else                { tv.append(String.join(", ", aids));}
            tv.append("\n");

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {                      // Android 15+: the Wallet app's observe mode
                tv.append("Note: background taps are blocked by the Wallet app "                      //      silences HCE unless we are in the foreground
                        + "(e.g. Google Wallet). Keep this app open when tapping.\n");
            }
        }

        try {
            VCard.Initialize(GetImageDirectory());                                                      // set up the classes NVM
            vcard = VCard.FactoryImageLoad(VCard.ActiveCardIdGet());                                    // Load the active CM image
        } catch (VCard.InsecurePlatformException e) {                                               // no TEE: explain, then close
            Log.d(TAG, "onCreate: " + e.getMessage());
            new AlertDialog.Builder(this)
                    .setTitle(R.string.platform_refused_title)
                    .setMessage(e.getMessage())
                    .setCancelable(false)
                    .setPositiveButton(android.R.string.ok, (dialog, which) -> finish())
                    .show();
            return;
        } catch (VCard.VirtualCardException e) {
            Log.d(TAG, "onCreate: Trouble loading image: " + e.getMessage());
            throw new RuntimeException(e);
        }

        ShowTitle();
    }

    private void ShowTitle() {                                                                      // bold title line above the log shows the card's name
        TextView tvTitle = findViewById(R.id.txtTitle);
        if (vcard == null) { tvTitle.setText(R.string.title_no_card); }
        else { tvTitle.setText(getString(R.string.title_card, vcard.NameGet(), vcard.TitleGet())); }
    }

    private List<String> GetDeclaredAids() {
        List<String> aids = new ArrayList<>();
        try {
            XmlResourceParser p = getResources().getXml(R.xml.nfc_hce_service);
            for (int ev = p.getEventType(); ev != XmlPullParser.END_DOCUMENT; ev = p.next()) {
                if (ev == XmlPullParser.START_TAG &&
                        ("aid-filter".equals(p.getName()) || "aid-prefix-filter".equals(p.getName()))) {
                    String aid = p.getAttributeValue("http://schemas.android.com/apk/res/android", "name");
                    if (aid != null) aids.add(aid.toUpperCase());
                }
            }
        } catch ( XmlPullParserException | IOException e) {
            Log.d(TAG, "AID lookup failed: " + e.getMessage());
        }
        return aids;
    }


        // =============================================================================================
    // AID routing
    //      While we are in the foreground our HCE service is the preferred
    //      handler for its AIDs, so another app registering the ITSO AID
    //      cannot trigger the chooser or steal the tap.
    //
    private CardEmulation GetCardEmulation() {                                                      // null if the device has no NFC
        NfcAdapter adapter = NfcAdapter.getDefaultAdapter(this);
        return (adapter != null) ? CardEmulation.getInstance(adapter) : null;
    }

    @Override
    protected void onResume() {
        super.onResume();
        CardEmulation cardEmulation = GetCardEmulation();
        if (cardEmulation != null) {
            boolean f = cardEmulation.setPreferredService(this, new ComponentName(this, CardEmulationService.class));
            Log.d(TAG, "setPreferredService: " + f);
        }
    }

    @Override
    protected void onPause() {
        CardEmulation cardEmulation = GetCardEmulation();
        if (cardEmulation != null) {
            cardEmulation.unsetPreferredService(this);                                              // hand AID routing back to the system
        }
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (vcard != null) {                                                                        // scrub the secrets before the GC gets them
            vcard.Dispose();
            vcard = null;
        }
        super.onDestroy();
    }

    private static final String LOG_TEXT_KEY = "logText";

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        TextView tv = findViewById(R.id.txtquestion);
        outState.putCharSequence(LOG_TEXT_KEY, tv.getText());
    }

    public void CloseButton(View v) {
        Log.d(TAG, "BUTTONS: User tapped the CloseButton");
        finish();
    }

    public void Print(String szMsg) {
        TextView tv = findViewById(R.id.txtquestion);
        tv.append(szMsg);
        while (tv.canScrollVertically(1)) {
            tv.scrollBy(0, 10);
        }
    }

    // =============================================================================================
    // File management
    //
    private VCard vcard;


    private String szCardSnapshot  = "SnapshotImage.json";
    private String GetAppPrivateDirectory() { return this.getFilesDir().getPath(); }
    private String GetAppPublicDirectory()  { return Objects.requireNonNull(getExternalFilesDir(null)).getPath(); }
    private String GetImageDirectory()      { return GetAppPrivateDirectory() + File.separator + "Image"; }     // card images: private storage


    private void ImportImage(String szFilename, boolean fP7m) {                                     // fP7m: signed and encrypted .p7m, else plain JSON
        if (vcard != null) {                                                                        // every path below replaces the image,
            vcard.Dispose();                                                                        //      so scrub the old one first
            vcard = null;
        }
        try {
            vcard = fP7m ? VCard.ImageImportP7m(szFilename) : VCard.ImageImportJson(szFilename);
            VCard.ActiveCardIdSet(vcard.CardIdGet());                                               // an imported card becomes the default
            Print("Image import: " + vcard.szFilename + " (card " + vcard.CardIdGet() + ")\n");
            ShowTitle();
            return;
        }
        catch (VCard.VirtualCardException e) {
            Print("VirtualCardException: " + e.getMessage() + "\n");
        }
        catch (Exception e) {
            Print("Exception: " + e.getMessage() + "\n");
        }
        Print("Image import failed. Substituting CMD0\n");
        try {
            vcard = new Cmd0();
        }
        catch (VCard.VirtualCardException e) {
            // this will not happen but it keeps the compiler happy!
        }
        ShowTitle();
    }

    private void ExportImage(String szJsonFilename) {
        if (vcard != null) {
            try {
                    vcard.Dispose();                                                                // the service may have updated the image since we
                    vcard = null;                                                                   //      loaded it, so export a fresh copy from NVM
                    vcard = VCard.FactoryImageLoad(VCard.ActiveCardIdGet());
                    vcard.ImageExportJson(szJsonFilename);
                    //Print("Image save: " + vcard.szSavedAsFilename + "\n");
            }
            catch (Exception e) {
                Print("Exception: " + e.getMessage() + "\n");
            }
        }
    }

    // =================================
    // Import Button
    //      triggers ImportImage(jsonFilename)
    // =================================

    public void ImportButton(View v) {
        //Print("Import\n");

        DialogProperties properties = new DialogProperties();
        properties.selection_type = DialogConfigs.FILE_SELECT;
        properties.selection_mode = DialogConfigs.SINGLE_MODE;
        properties.root = new File(GetAppPublicDirectory());
        properties.error_dir = new File(GetAppPublicDirectory());
        properties.offset = new File(GetAppPublicDirectory());
        properties.extensions = null;

        FilePickerDialog dialog = new FilePickerDialog(MainActivity.this, properties);
        dialog.setTitle("Select an image File");
        dialog.setDialogSelectionListener(new DialogSelectionListener() {
            @Override
            public void onSelectedFilePaths(String[] files) {
                //files is the array of the paths of files selected by the Application User.
                if (files != null && files.length > 0) {
                    Log.d(TAG, "Selected fileName is " + files[0]);
                    //Print("Selected: " + files[0] + "\n");
                    ImportImage(files[0], false);
                }
            }

        });
        dialog.show();
    }

    // =================================
    // Import P7M Button
    //      as Import JSON, for a .p7m file:
    //      signed by the host, encrypted to
    //      this app's key.
    // =================================

    public void ImportP7mButton(View v) {
        DialogProperties properties = new DialogProperties();
        properties.selection_type = DialogConfigs.FILE_SELECT;
        properties.selection_mode = DialogConfigs.SINGLE_MODE;
        properties.root = new File(GetAppPublicDirectory());
        properties.error_dir = new File(GetAppPublicDirectory());
        properties.offset = new File(GetAppPublicDirectory());
        properties.extensions = new String[]{".p7m"};                                               // only .p7m files are listed

        FilePickerDialog dialog = new FilePickerDialog(MainActivity.this, properties);
        dialog.setTitle("Select a .p7m image file");
        dialog.setDialogSelectionListener(files -> {
            if (files != null && files.length > 0) {
                Log.d(TAG, "Selected p7m file is " + files[0]);
                ImportImage(files[0], true);
            }
        });
        dialog.show();
    }

    // =================================
    // Cards Button
    //      pick the default card: the one
    //      the service presents to readers.
    // =================================

    public void CardsButton(View v) {
        Log.d(TAG, "BUTTONS: User tapped the CardsButton");
        ArrayList<VCard.CardInfo> cards = VCard.CardList();
        if (cards.isEmpty()) {
            Print("No cards stored. Use Import to add one.\n");
            return;
        }

        String   szActive = VCard.ActiveCardIdGet();
        String[] aszItems = new String[cards.size()];
        int      iChecked = -1;
        for (int i = 0; i < cards.size(); i++) {
            VCard.CardInfo card = cards.get(i);
            aszItems[i] = getString(R.string.title_card, card.szName, card.szTitle);                // szName: szTitle
            if (card.szCardId.equals(szActive)) { iChecked = i; }
        }

        new AlertDialog.Builder(this)
                .setTitle(R.string.cards_picker_title)
                .setSingleChoiceItems(aszItems, iChecked, (dialog, which) -> {
                    dialog.dismiss();
                    SelectCard(cards.get(which));
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void SelectCard(VCard.CardInfo card) {
        if (vcard != null) {                                                                        // scrub the card we are leaving
            vcard.Dispose();
            vcard = null;
        }
        try {
            VCard.ActiveCardIdSet(card.szCardId);                                                   // the service picks it up on the next SELECT
            vcard = VCard.FactoryImageLoad(card.szCardId);
            Print("Default card: " + card.szName + ": " + card.szTitle + " (" + card.szCardId + ")\n");
        }
        catch (VCard.VirtualCardException e) {
            Print("VirtualCardException: " + e.getMessage() + "\n");
        }
        ShowTitle();
    }

    // =================================
    // Delete Button
    //      delete the default card. The card
    //      decides if that is OK, needs the
    //      user's confirmation, or is forbidden.
    // =================================

    public void DeleteButton(View v) {
        Log.d(TAG, "BUTTONS: User tapped the DeleteButton");
        if (vcard != null) {                                                                        // the service may have updated the image since we
            vcard.Dispose();                                                                        //      loaded it, so judge a fresh copy from NVM
            vcard = null;
        }
        try {
            vcard = VCard.FactoryImageLoad(VCard.ActiveCardIdGet());
        }
        catch (VCard.VirtualCardException e) {
            Print("VirtualCardException: " + e.getMessage() + "\n");
            ShowTitle();
            return;
        }

        vcard.Delete(new VCard.DeleteUi() {
            @Override
            public void Ask(String szPrompt, Runnable onConfirm) {
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle(R.string.delete_title)
                        .setMessage(szPrompt)
                        .setPositiveButton(R.string.delete_confirm, (dialog, which) -> onConfirm.run())
                        .setNegativeButton(android.R.string.cancel, (dialog, which) -> Print("Delete cancelled\n"))
                        .show();
            }

            @Override
            public void Forbid(String szReason) {
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle(R.string.delete_forbidden_title)
                        .setMessage(szReason)
                        .setPositiveButton(android.R.string.ok, null)
                        .show();
            }

            @Override
            public void Deleted(String szCardId) {
                Print("Deleted card " + szCardId + "\n");
                if (vcard != null) {                                                                // scrub the deleted card's secrets
                    vcard.Dispose();
                    vcard = null;
                }
                try {
                    vcard = VCard.FactoryImageLoad(VCard.ActiveCardIdGet());                        // the new default card, or CMD0 if none are left
                }
                catch (VCard.VirtualCardException e) {
                    Print("VirtualCardException: " + e.getMessage() + "\n");
                }
                ShowTitle();
            }
        });
    }

    public void ExportButton(View v) {
        Print("Export\n");
        String szFilename = GetAppPublicDirectory() +  File.separator + szCardSnapshot;
        ExportImage(szFilename);
    }

    // =================================
    // Export Cert Button
    //      write the application key's
    //      certificate (PEM) next to the
    //      JSON images, for the host.
    // =================================

    private static final String szAppCertExport = "AppCert.Cer";

    public void ExportCertButton(View v) {
        String szPem = VCard.AppPublicKeyGet();
        if (szPem == null) {
            Print("Export cert: application key certificate unavailable\n");
            return;
        }
        File file = new File(GetAppPublicDirectory(), szAppCertExport);
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(file)) {                  // replaces any earlier export
            out.write(szPem.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            Print("Export cert: " + file.getPath() + "\n");
            Print("Make .p7m files for this phone with -keyopt rsa_mgf1_md:" + VCard.AppKeyMgf1Get() + "\n");
        }
        catch (IOException e) {
            Print("Export cert failed: " + e.getMessage() + "\n");
        }
    }


}
