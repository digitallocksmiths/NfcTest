package com.digitallocksmiths.ItsoHce;

import android.annotation.SuppressLint;
import android.content.ComponentName;
import android.content.res.XmlResourceParser;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.nfc.NfcAdapter;
import android.nfc.cardemulation.CardEmulation;
import android.os.Build;
import android.os.Bundle;
import android.text.method.ScrollingMovementMethod;
import android.util.Log;
import android.view.GestureDetector;
import android.view.MotionEvent;
import android.view.View;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.digitallocksmiths.ItsoHce.VcardCmd0.Cmd0;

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

        findViewById(R.id.buttonImportP7m).setOnClickListener(this::ImportP7mButton);
        findViewById(R.id.buttonExport).setOnClickListener(this::ExportButton);
        findViewById(R.id.buttonExportCert).setOnClickListener(this::ExportCertButton);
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

        ShowCard();
    }

    private void ShowCard() {                                                                       // the card's name in the banner; its picture, title overlaid
        TextView  tvName  = findViewById(R.id.txtTitle);
        TextView  tvTitle = findViewById(R.id.cardTitle);
        ImageView ivCard  = findViewById(R.id.cardImage);

        if (vcard == null) {
            tvName.setText(R.string.title_no_card);
            tvTitle.setText("");
        } else {
            tvName.setText(vcard.NameGet());
            tvTitle.setText(vcard.TitleGet());
        }

        ivCard.setImageBitmap(CardBitmap((vcard == null) ? null : vcard.CardIdGet()));              // null: nothing shown, nothing broken
        ShowStack();
    }

    private static Bitmap CardBitmap(String szCardId) {                                             // the card's picture, or the placeholder
        byte[] baImage = VCard.GraphicGet(szCardId);
        return (baImage == null) ? null : BitmapFactory.decodeByteArray(baImage, 0, baImage.length);
    }

    // =================================
    // Card stack
    //      with more than one card, the
    //      top card shrinks a little and
    //      the next two in CardList order
    //      peek out behind it. Swiping the
    //      top card aside, left or right,
    //      selects the next card: one way
    //      round the stack.
    // =================================

    private static final float STACK_SCALE  = 0.88f;                                               // cards shrink to this when stacked
    private static final float STACK_STEP_X = 0.025f;                                              // each card behind: this much of the width to the right,
    private static final float STACK_STEP_Y = 0.05f;                                               //      this much of the height up
    private static final float SWIPE_DISTANCE = 0.3f;                                             // a drag past this much of the card width selects too

    private void ShowStack() {
        View      top   = findViewById(R.id.cardTop);
        ImageView back1 = findViewById(R.id.cardBack1);
        ImageView back2 = findViewById(R.id.cardBack2);

        ArrayList<VCard.CardInfo> cards = VCard.CardList();
        int iActive = ActiveIndex(cards);
        int iBehind = (iActive < 0) ? 0 : Math.min(cards.size() - 1, 2);                          // cards shown behind: 0, 1 or 2

        back1.setVisibility(iBehind >= 1 ? View.VISIBLE : View.INVISIBLE);
        back2.setVisibility(iBehind >= 2 ? View.VISIBLE : View.INVISIBLE);
        if (iBehind >= 1) back1.setImageBitmap(CardBitmap(cards.get((iActive + 1) % cards.size()).szCardId));   // the next card,
        if (iBehind >= 2) back2.setImageBitmap(CardBitmap(cards.get((iActive + 2) % cards.size()).szCardId));   //      then the one after

        top.post(() -> {                                                                            // sizes are known once laid out
            float fScale = (iBehind == 0) ? 1f : STACK_SCALE;
            float fShift = iBehind / 2f;                                                            // centre the stack in the card area
            Place(top,   0, fScale, fShift);
            Place(back1, 1, fScale, fShift);
            Place(back2, 2, fScale, fShift);
            top.setAlpha(1f);
        });

        top.setOnTouchListener(iBehind == 0 ? null : SwipeListener(top, cards, iActive));
    }

    private static void Place(View v, int iDepth, float fScale, float fShift) {                    // iDepth 0 is the top card
        v.setScaleX(fScale);
        v.setScaleY(fScale);
        v.setTranslationX((iDepth - fShift) *  STACK_STEP_X * v.getWidth());
        v.setTranslationY((iDepth - fShift) * -STACK_STEP_Y * v.getHeight());
    }

    private static int ActiveIndex(ArrayList<VCard.CardInfo> cards) {
        String szActive = VCard.ActiveCardIdGet();
        for (int i = 0; i < cards.size(); i++) {
            if (cards.get(i).szCardId.equals(szActive)) return i;
        }
        return -1;
    }

    @SuppressLint("ClickableViewAccessibility")                                                    // a swipe, not a click
    private View.OnTouchListener SwipeListener(View top, ArrayList<VCard.CardInfo> cards, int iActive) {
        float[] afDown = new float[2];                                                              // the card's resting x, the finger's start x
        java.util.function.IntConsumer SwipeAway = iDir -> {                                        // iDir -1 left, +1 right: either way, the next card
            int iNext = (iActive + 1) % cards.size();                                               // one way round the stack
            top.setOnTouchListener(null);                                                           // one swipe at a time
            top.animate()
                    .translationX(afDown[0] + iDir * top.getWidth() * 1.2f)
                    .alpha(0f)
                    .setDuration(180)
                    .withEndAction(() -> SelectCard(cards.get(iNext)))                             // SelectCard redraws the stack
                    .start();
        };
        GestureDetector detector = new GestureDetector(this, new GestureDetector.SimpleOnGestureListener() {
            @Override
            public boolean onDown(@NonNull MotionEvent e) { return true; }

            @Override
            public boolean onFling(MotionEvent e1, @NonNull MotionEvent e2, float vx, float vy) {
                if (Math.abs(vx) < Math.abs(vy)) return false;                                     // mostly vertical: not a swipe
                SwipeAway.accept(vx < 0 ? -1 : 1);
                return true;
            }
        });
        return (v, event) -> {
            int iAction = event.getActionMasked();
            if (iAction == MotionEvent.ACTION_DOWN) {
                afDown[0] = v.getTranslationX();
                afDown[1] = event.getRawX();                                                        // raw: the card moves under the finger
            }
            else if (iAction == MotionEvent.ACTION_MOVE) {
                float fDragged = event.getRawX() - afDown[1];
                v.setTranslationX(afDown[0] + fDragged);                                            // follow the finger
            }

            MotionEvent screen = MotionEvent.obtain(event);                                         // the detector must see screen positions too, or
            screen.setLocation(event.getRawX(), event.getRawY());                                   //      a card that follows the finger never "moves"
            boolean bFlung = detector.onTouchEvent(screen);
            screen.recycle();

            if (iAction == MotionEvent.ACTION_UP && !bFlung) {
                float fDragged = event.getRawX() - afDown[1];
                if (Math.abs(fDragged) > v.getWidth() * SWIPE_DISTANCE) {                           // dragged far enough: a slow swipe counts
                    SwipeAway.accept(fDragged < 0 ? -1 : 1);
                } else {
                    v.animate().translationX(afDown[0]).setDuration(150).start();                  // not far enough: spring back
                }
            }
            else if (iAction == MotionEvent.ACTION_CANCEL) {
                v.animate().translationX(afDown[0]).setDuration(150).start();
            }
            return true;
        };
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


    private void ImportImage(String szP7mFilename) {                                                // a signed and encrypted .p7m card file
        if (vcard != null) {                                                                        // every path below replaces the image,
            vcard.Dispose();                                                                        //      so scrub the old one first
            vcard = null;
        }
        try {
            vcard = VCard.ImageImportP7m(szP7mFilename);
            VCard.ActiveCardIdSet(vcard.CardIdGet());                                               // an imported card becomes the default
            Print("Image import: " + vcard.szFilename + " (card " + vcard.CardIdGet() + ")\n");
            ImportGraphic(new File(szP7mFilename).getParentFile(), vcard.CardIdGet());
            ShowCard();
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
        ShowCard();
    }

    // After a card import: if the folder it came from holds <CardId>.webp.p7m (any letter case),
    // deliver it with VCard.GraphicSet. No file is not an error; a bad one is reported, but the
    // card stays imported.
    private void ImportGraphic(File dir, String szCardId) {
        if (dir == null) return;
        String szWanted = (szCardId + ".webp.p7m").toLowerCase(java.util.Locale.ROOT);
        File[] found = dir.listFiles((d, name) -> name.toLowerCase(java.util.Locale.ROOT).equals(szWanted));
        if (found == null || found.length == 0) return;
        try {
            VCard.GraphicSet(found[0].getAbsolutePath());
            Print("Graphic import: " + found[0].getName() + "\n");
        }
        catch (Exception e) {
            Print("Graphic import failed: " + e.getMessage() + "\n");
        }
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
    // Import P7M Button
    //      import a card from a .p7m file:
    //      signed by the host, encrypted to
    //      this app's key. Cards are never
    //      imported as plain JSON.
    // =================================

    public void ImportP7mButton(View v) {
        // The file picker library matches only the last extension (".p7m"), which would also
        // list card graphics (".webp.p7m"); so list the public directory ourselves.
        File dir = new File(GetAppPublicDirectory());
        File[] found = dir.listFiles((d, name) -> name.toLowerCase(java.util.Locale.ROOT).endsWith(".json.p7m"));
        if (found == null || found.length == 0) {
            Print("No .json.p7m card files in " + dir + "\n");
            return;
        }
        java.util.Arrays.sort(found);
        String[] names = new String[found.length];
        for (int i = 0; i < found.length; i++) names[i] = found[i].getName();

        new AlertDialog.Builder(this)
                .setTitle("Select a .json.p7m card file")
                .setItems(names, (dialog, which) -> {
                    Log.d(TAG, "Selected p7m file is " + found[which]);
                    ImportImage(found[which].getAbsolutePath());
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    // =================================
    // Select a card
    //      make it the default card: the
    //      one the service presents to
    //      readers. Called by a swipe of
    //      the card stack.
    // =================================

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
        ShowCard();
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
            ShowCard();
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
                ShowCard();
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
