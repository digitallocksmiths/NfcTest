package com.digitallocksmiths.ItsoHce;

import android.annotation.SuppressLint;
import android.content.ComponentName;
import android.content.res.XmlResourceParser;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.nfc.NfcAdapter;
import android.nfc.cardemulation.CardEmulation;
import android.nfc.cardemulation.HostApduService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.method.ScrollingMovementMethod;
import android.text.style.TypefaceSpan;
import android.util.Log;
import android.view.GestureDetector;
import android.view.MotionEvent;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.digitallocksmiths.ItsoHce.Itso.Directory;
import com.digitallocksmiths.ItsoHce.Itso.Helpers;
import com.digitallocksmiths.ItsoHce.Itso.Ipe;
import com.digitallocksmiths.ItsoHce.Itso.Shell;
import com.digitallocksmiths.ItsoHce.Itso.TTLog;
import com.digitallocksmiths.ItsoHce.Itso.ValueRecordGroup;
import com.digitallocksmiths.ItsoHce.VcardCmd0.Cmd0;

import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserException;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

public class MainActivity extends AppCompatActivity {

    private static final String TAG = "MyGui";

    public static String PACKAGE_NAME;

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

        List<String> aids = getDeclaredAids();

        boolean bRestored = savedInstanceState != null && savedInstanceState.containsKey(LOG_TEXT_KEY);
        bLogRestored = bRestored;                                                                       // ShowCard: don't print the IPE table twice
        if (bRestored) {                                                                                // recreated (e.g. rotation): put the log back
            tv.setText(savedInstanceState.getCharSequence(LOG_TEXT_KEY));
            tv.post(() -> Print(""));                                                                   // scroll to the end once laid out
            iSessionsSeen = savedInstanceState.getInt(SESSIONS_SEEN_KEY, -1);                           // the log is as old as that page: -1, unknown, reloads
        } else {
            Note("NFC HCE Service is active.\n");                                                   // under the first card page
            Note("AID: " + (aids.isEmpty() ? "none" : String.join(", ", aids)) + "\n");

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {                      // Android 15+: the Wallet app's observe mode
                Note("Note: background taps are blocked by the Wallet app "                             //      silences HCE unless we are in the foreground
                        + "(e.g. Google Wallet). Keep this app open when tapping.\n");
            }
        }

        try {
            VCard.Initialize(getImageDirectory());                                                      // set up the classes NVM
            vcard = VCard.FactoryImageLoad(VCard.getActiveCardId());                                    // Load the active CM image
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
        bCardReady = true;
    }

    private void ShowCard() {                                                                       // the card's name in the banner; its picture, title overlaid
        TextView  tvName  = findViewById(R.id.txtTitle);
        TextView  tvTitle = findViewById(R.id.cardTitle);
        ImageView ivCard  = findViewById(R.id.cardImage);

        if (vcard == null) {
            tvName.setText(R.string.title_no_card);
            tvTitle.setText("");
        } else {
            tvName.setText(vcard.getName());
            tvTitle.setText(vcard.getTitle());
        }

        ivCard.setImageBitmap(CardBitmap((vcard == null) ? null : vcard.getCardId()));              // null: nothing shown, nothing broken
        ShowStack();
        ItsoProfileRead();

        TextView tvIsrn = findViewById(R.id.cardIsrn);                                              // across the top of the picture
        tvIsrn.setText(IsrnText(itsoShell));

        if (bLogRestored) { bLogRestored = false; }                                                 // recreated: the restored log already has the page
        else              { CardPagePrint(); }
    }

    private boolean bLogRestored;                                                                   // set by onCreate when it put the old log back

    // =================================
    // Card page
    //      every time a card is shown the
    //      log starts afresh: the card,
    //      its IPEs, then any notes the
    //      action that showed it left.
    // =================================

    private final StringBuilder sbNotes     = new StringBuilder();
    private final StringBuilder sbLeadNotes = new StringBuilder();

    private void Note(String szMsg)     { sbNotes.append(szMsg); }                                 // for the foot of the next card page
    private void NoteLead(String szMsg) { sbLeadNotes.append(szMsg); }                             // for under the card, before the IPEs (import)

    private void CardPagePrint() {
        iSessionsSeen = CardEmulationService.getSessionsEnded();                                    // this page reflects every session ended so far
        PrintClear();
        if (vcard == null) {
            Print("No card\n");
        } else {
            String szId = vcard.getCardId();
            Print("Card ID: " + ((szId == null || szId.isEmpty()) ? "(none)" : szId) + ":" + vcard.getImageAge() + "\n");
            Print(vcard.getName() + ", " + vcard.getTitle() + "\n\n");
        }
        if (sbLeadNotes.length() > 0) {
            Print(sbLeadNotes + "\n");
            sbLeadNotes.setLength(0);
        }
        if (vcard != null) {
            IpeTablePrint();
        }
        if (sbNotes.length() > 0) {
            Print("\n" + sbNotes);
            sbNotes.setLength(0);
        }
        TextView tv = findViewById(R.id.txtquestion);
        tv.scrollTo(0, 0);                                                                          // the page from its top: card and IPEs first
    }

    // The IPEs as a table in the log, one row per IPE slot:
    //      slot number, OID, TYP, PTYP and EXP.
    private void IpeTablePrint() {
        if (itsoIpes.isEmpty()) {
            Print("No IPEs on this card\n");
            LogDtsPrint();
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append(String.format(Locale.ROOT, "%2s %5s %4s %4s  %s\n", "#", "OID", "TYP", "PTYP", "EXP"));
        for (int i = 0; i < itsoIpes.size(); i++) {
            Ipe ipe = itsoIpes.get(i);
            if (ipe == null) {
                sb.append(String.format(Locale.ROOT, "%2d  (vacant)\n", i + 1));
                continue;
            }
            sb.append(String.format(Locale.ROOT, "%2d %5d %4d %4d  %s\n",
                    i + 1, ipe.getOID(), ipe.getTYP(), ipe.getPTYP(), Helpers.Date2Text(ipe.getEXP())));
        }
        Print("IPEs:\n");
        PrintMono(sb.toString());
        LogDtsPrint();
    }

    // The TT log's date-time stamp, as the row after the IPEs: the log is directory entry E,
    //      the IPEs are 1..E-1. Only the first TTLog, the log's directory entry, has the DTS.
    private void LogDtsPrint() {
        if (itsoLogs.isEmpty()) return;
        PrintMono(String.format(Locale.ROOT, "%2d  LOG: %s\n",
                itsoIpes.size() + 1, Helpers.Dts2Text(itsoLogs.get(0).getDTS())));
    }

    // The ISRN as its 18 hex digits, grouped IIN(6) OID(4) ISSN(7) CHD(1),
    //      e.g. "633597 0001 1234567 8". "" if there is no shell.
    private static String IsrnText(Shell shell) {
        if (shell == null) return "";
        String szHex = VCard.bytesToHex(shell.getIsrn());
        return szHex.substring(0, 6) + " " + szHex.substring(6, 10) + " " + szHex.substring(10, 17) + " " + szHex.substring(17);
    }

    // =================================
    // ITSO profile
    //      the displayed card's ITSO data,
    //      read each time a card is shown.
    //      Nulls and empty lists when there
    //      is no card, or it has no such data.
    // =================================

    private Shell                  itsoShell;                                                       // null if none
    private Directory              itsoDirectory;                                                   // null if none
    private List<Ipe>              itsoIpes = new ArrayList<>();                                    // one per IPE slot; null for a vacant slot
    private List<ValueRecordGroup> itsoVrgs = new ArrayList<>();                                    // one per IPE slot; null if the slot has none
    private List<TTLog>            itsoLogs = new ArrayList<>();                                    // one per log record

    private void ItsoProfileRead() {
        itsoShell     = null;
        itsoDirectory = null;
        itsoIpes      = new ArrayList<>();
        itsoVrgs      = new ArrayList<>();
        itsoLogs      = new ArrayList<>();
        if (vcard == null) return;

        itsoShell     = vcard.getItsoShell();
        itsoDirectory = vcard.getItsoDirectory();
        itsoIpes      = vcard.getItsoIpe();
        itsoVrgs      = vcard.getItsoVrg();
        itsoLogs      = vcard.getItsoLog();
    }

    private static Bitmap CardBitmap(String szCardId) {                                             // the card's picture, or the placeholder
        byte[] baImage = VCard.getGraphic(szCardId);
        return (baImage == null) ? null : BitmapFactory.decodeByteArray(baImage, 0, baImage.length);
    }

    // =================================
    // Card stack
    //      with more than one card, the
    //      top card shrinks a little and
    //      the next two in getCardList order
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

        ArrayList<VCard.CardInfo> cards = VCard.getCardList();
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
        String szActive = VCard.getActiveCardId();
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
                    .withEndAction(() -> {
                        if (bSessionActive) { ShowStack(); }                                        // a session began while it flew: put it back
                        else                { SelectCard(cards.get(iNext)); }                       // SelectCard redraws the stack
                    })
                    .start();
        };
        boolean[] abLive = new boolean[1];                                                          // this gesture may move the card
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
                abLive[0] = !bSessionActive;                                                        // no swiping while a reader has the card
                afDown[0] = v.getTranslationX();
                afDown[1] = event.getRawX();                                                        // raw: the card moves under the finger
            }
            else if (abLive[0] && bSessionActive) {                                                 // a session began mid-drag:
                abLive[0] = false;                                                                  //      drop the gesture,
                v.animate().translationX(afDown[0]).setDuration(150).start();                      //      spring back
            }
            if (!abLive[0]) return true;                                                            // the rest of a dropped gesture

            if (iAction == MotionEvent.ACTION_MOVE) {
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

    private List<String> getDeclaredAids() {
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
    private CardEmulation getCardEmulation() {                                                      // null if the device has no NFC
        NfcAdapter adapter = NfcAdapter.getDefaultAdapter(this);
        return (adapter != null) ? CardEmulation.getInstance(adapter) : null;
    }

    @Override
    protected void onResume() {
        super.onResume();
        CardEmulation cardEmulation = getCardEmulation();
        if (cardEmulation != null) {
            boolean f = cardEmulation.setPreferredService(this, new ComponentName(this, CardEmulationService.class));
            Log.d(TAG, "setPreferredService: " + f);
        }
        CardEmulationService.setSessionListener(sessionListener);                                   // show reader sessions while we are visible
        SessionCatchUp();
    }

    // While we were away (in the background, or rebuilt after a rotation) a session may have
    // started, or ended, unheard. Ask the service: lock and outline the card for a session in
    // progress; reload the card if one has ended since the page was printed. A reload waits
    // for the end of a session in progress, which reloads anyway.
    private void SessionCatchUp() {
        if (!bCardReady) return;                                                                    // onCreate refused the phone: no card to show
        bSessionActive = CardEmulationService.getSessionCardId() != null;
        SessionBorderShow(bSessionActive);
        if (!bSessionActive && iSessionsSeen != CardEmulationService.getSessionsEnded()) {
            Log.d(TAG, "SessionCatchUp: a session ended unheard, reloading");
            CardReload();
        }
    }

    private int     iSessionsSeen = -1;                                                             // the service's getSessionsEnded when the page was printed
    private boolean bCardReady;                                                                     // onCreate got as far as showing a card

    // =============================================================================================
    // Reader sessions
    //      the service tells us when a reader selects the card and when it goes.
    //      Only while the GUI is in the foreground: onResume to onPause.
    //
    // Callbacks come on the main thread inside the service's own call, so the work is posted
    // to run after the service has returned: the reader is never kept waiting for the GUI.
    private final Handler uiHandler = new Handler(Looper.getMainLooper());

    // A reader has the card: from SessionStart to SessionEnd. The card stack cannot be swiped
    // meanwhile, so the active card cannot change under the reader. Cleared in onPause, since
    // the end of a session is not reported while the GUI is not listening.
    private volatile boolean bSessionActive;

    private final CardEmulationService.SessionListener sessionListener = new CardEmulationService.SessionListener() {
        @Override
        public void SessionStart(String szCardId) {
            bSessionActive = true;                                                                  // at once: a swipe ending now must see it
            Log.d(TAG, "Session start: card " + szCardId);
            uiHandler.post(() -> {
                findViewById(R.id.cardTop).animate().cancel();                                      // stop a swipe in flight (its selection too)
                ShowStack();                                                                        //      and put the card back where it was
                SessionBorderShow(true);
            });
        }

        @Override
        public void SessionEnd(int iReason) {
            bSessionActive = false;
            Log.d(TAG, "Session end: " + ((iReason == HostApduService.DEACTIVATION_DESELECTED) ? "deselected" : "reader gone"));
            uiHandler.post(() -> {
                SessionBorderShow(false);
                CardReload();                                                                       // the reader may have changed the card
            });
        }
    };

    private void SessionBorderShow(boolean bShow) {                                                 // the red outline round the card: a reader has it
        FrameLayout top = findViewById(R.id.cardTop);
        top.setForeground(bShow ? ContextCompat.getDrawable(this, R.drawable.session_border) : null);
    }

    private void CardReload() {                                                                     // the active card afresh from NVM
        if (vcard != null) {
            vcard.Dispose();
            vcard = null;
        }
        try {
            vcard = VCard.FactoryImageLoad(VCard.getActiveCardId());
        }
        catch (VCard.VirtualCardException e) {
            Note("VirtualCardException: " + e.getMessage() + "\n");
        }
        ShowCard();                                                                                 // re-reads the ITSO profile, a new card page
    }

    @Override
    protected void onPause() {
        CardEmulationService.setSessionListener(null);
        bSessionActive = false;                                                                     // we will not hear the end: don't stay locked
        SessionBorderShow(false);
        CardEmulation cardEmulation = getCardEmulation();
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

    private static final String LOG_TEXT_KEY      = "logText";
    private static final String SESSIONS_SEEN_KEY = "sessionsSeen";

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        TextView tv = findViewById(R.id.txtquestion);
        outState.putCharSequence(LOG_TEXT_KEY, tv.getText());
        outState.putInt(SESSIONS_SEEN_KEY, iSessionsSeen);                                          // so a rebuilt GUI knows how old the log is
    }

    public void CloseButton(View v) {
        Log.d(TAG, "BUTTONS: User tapped the CloseButton");
        finish();
    }

    public void Print(CharSequence szMsg) {
        TextView tv = findViewById(R.id.txtquestion);
        tv.append(szMsg);
        while (tv.canScrollVertically(1)) {
            tv.scrollBy(0, 10);
        }
    }

    public void PrintClear() {                                                                      // empty the log: a new card starts a fresh one
        TextView tv = findViewById(R.id.txtquestion);
        tv.setText("");
        tv.scrollTo(0, 0);
    }

    public void PrintMono(String szMsg) {                                                           // in a fixed-width font, so tables line up
        SpannableString ss = new SpannableString(szMsg);
        ss.setSpan(new TypefaceSpan("monospace"), 0, ss.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        Print(ss);
    }

    // =============================================================================================
    // File management
    //
    private VCard vcard;


    private String getAppPrivateDirectory() { return this.getFilesDir().getPath(); }
    private String getAppPublicDirectory()  { return Objects.requireNonNull(getExternalFilesDir(null)).getPath(); }
    private String getImageDirectory()      { return getAppPrivateDirectory() + File.separator + "Image"; }     // card images: private storage


    private void ImportImage(String szP7mFilename) {                                                // a signed and encrypted .p7m card file
        if (vcard != null) {                                                                        // every path below replaces the image,
            vcard.Dispose();                                                                        //      so scrub the old one first
            vcard = null;
        }
        try {
            VCard imported = VCard.FactoryImageImportP7m(szP7mFilename);
            String szId = imported.getCardId();
            if (imported.fUpdate) {                                                                 // an update: the active card stays as it is
                NoteLead("Image update: " + imported.szFilename + " (card " + szId + ", now age " + imported.getImageAge() + ")\n");
                ImportGraphic(new File(szP7mFilename).getParentFile(), szId);
                if (szId.equals(VCard.getActiveCardId())) {
                    vcard = imported;                                                               //      it updated the active card: show it
                } else {
                    imported.Dispose();                                                             //      another card: show the active one
                    vcard = VCard.FactoryImageLoad(VCard.getActiveCardId());
                }
                ShowCard();
                return;
            }
            vcard = imported;                                                                       // a new card becomes the default
            VCard.setActiveCardId(szId);
            NoteLead("Image import: " + vcard.szFilename + " (card " + szId + ")\n");
            ImportGraphic(new File(szP7mFilename).getParentFile(), szId);
            ShowCard();
            return;
        }
        catch (VCard.VirtualCardException e) {
            NoteLead("VirtualCardException: " + e.getMessage() + "\n");
        }
        catch (Exception e) {
            NoteLead("Exception: " + e.getMessage() + "\n");
        }
        NoteLead("Image import failed: the active card is unchanged\n");                           // nothing was stored: show the active card again
        CardReload();
    }

    // After a card import: if the folder it came from holds <CardId>.webp.p7m (any letter case),
    // deliver it with VCard.setGraphic. No file is not an error; a bad one is reported, but the
    // card stays imported.
    private void ImportGraphic(File dir, String szCardId) {
        if (dir == null) return;
        String szWanted = (szCardId + ".webp.p7m").toLowerCase(java.util.Locale.ROOT);
        File[] found = dir.listFiles((d, name) -> name.toLowerCase(java.util.Locale.ROOT).equals(szWanted));
        if (found == null || found.length == 0) return;
        try {
            VCard.setGraphic(found[0].getAbsolutePath());
            NoteLead("Graphic import: " + found[0].getName() + "\n");
        }
        catch (Exception e) {
            NoteLead("Graphic import failed: " + e.getMessage() + "\n");
        }
    }

    private void ExportImage() {                                                                    // the active card, signed and encrypted for the host
        if (vcard != null) {
            try {
                    vcard.Dispose();                                                                // the service may have updated the image since we
                    vcard = null;                                                                   //      loaded it, so export a fresh copy from NVM
                    vcard = VCard.FactoryImageLoad(VCard.getActiveCardId());
                    if (vcard instanceof Cmd0) {                                                    // nothing stored: nothing to export
                        Print("Export: no card to export\n");
                        return;
                    }
                    String szFile = vcard.ImageExportP7m(getAppPublicDirectory());                  // <UID>_<iAge>.json.p7m
                    Print("Export: " + szFile + "\n");
            }
            catch (Exception e) {
                Print("Export failed: " + e.getMessage() + "\n");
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

    // Import and Delete change the active card, so, like the swipe, they wait for the reader
    // to go. Checked when the button is tapped and again when its dialog is answered, since a
    // session can start while the dialog is open.
    private boolean SessionRefuses(String szAction) {
        if (!bSessionActive) return false;
        Print(szAction + ": not while a reader has the card. Try again when the session ends.\n");
        return true;
    }

    public void ImportP7mButton(View v) {
        if (SessionRefuses("Import")) return;
        // The file picker library matches only the last extension (".p7m"), which would also
        // list card graphics (".webp.p7m"); so list the public directory ourselves.
        File dir = new File(getAppPublicDirectory());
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
                    if (SessionRefuses("Import")) return;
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
            VCard.setActiveCardId(card.szCardId);                                                   // the service picks it up on the next SELECT
            vcard = VCard.FactoryImageLoad(card.szCardId);
        }
        catch (VCard.VirtualCardException e) {
            Note("VirtualCardException: " + e.getMessage() + "\n");
        }
        ShowCard();                                                                                 // its page names the card
    }

    // =================================
    // Delete Button
    //      list the stored cards and delete
    //      the one the user picks. The card
    //      decides if that is OK, needs the
    //      user's confirmation, or is forbidden.
    //      VCard.ImageDelete judges a fresh
    //      copy from NVM, not our loaded one.
    // =================================

    public void DeleteButton(View v) {
        Log.d(TAG, "BUTTONS: User tapped the DeleteButton");
        if (SessionRefuses("Delete")) return;
        ArrayList<VCard.CardInfo> cards = VCard.getCardList(true);                                  // unreadable cards too: only Delete can remove them
        if (cards.isEmpty()) {
            Print("No stored cards to delete\n");
            return;
        }
        String   szActive = VCard.getActiveCardId();
        String[] names    = new String[cards.size()];
        for (int i = 0; i < names.length; i++) {
            names[i] = CardLabel(cards.get(i)) + (cards.get(i).szCardId.equals(szActive) ? " - active" : "");
        }

        new AlertDialog.Builder(this)
                .setTitle("Select a card to delete")
                .setItems(names, (dialog, which) -> {
                    Log.d(TAG, "Selected card to delete is " + cards.get(which).szCardId);
                    if (SessionRefuses("Delete")) return;
                    DeleteCard(cards.get(which));
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void DeleteCard(VCard.CardInfo card) {
        long lToken;
        try {
            lToken = VCard.ImageDelete(card.szCardId);                                              // 0: deleted already; else confirm first
        }
        catch (VCard.VirtualCardException e) {                                                      // refused: no such card, or forbidden
            DeleteRefused(e);
            return;
        }
        if (lToken == 0) {
            CardDeleted(card.szCardId);
            return;
        }
        String szWhy = card.fReadable ? " is not empty.\n"                                          // not empty, or unreadable: the user must confirm
                                      : " cannot be read: its contents are unknown.\n";
        new AlertDialog.Builder(this)
                .setTitle(R.string.delete_title)
                .setMessage("Card " + CardLabel(card) + szWhy
                          + "Deleting it is final and cannot be undone. Continue?")
                .setPositiveButton(R.string.delete_confirm, (dialog, which) -> {
                    if (SessionRefuses("Delete")) return;
                    try {
                        VCard.ImageDelete(card.szCardId, lToken);                                   // throws if the card was used meanwhile
                        CardDeleted(card.szCardId);
                    }
                    catch (VCard.VirtualCardException e) {
                        DeleteRefused(e);
                    }
                })
                .setNegativeButton(android.R.string.cancel, (dialog, which) -> Print("Delete cancelled\n"))
                .show();
    }

    private static String CardLabel(VCard.CardInfo card) {                                          // as the delete list and its confirmation show it
        return card.fReadable ? card.szName + ": " + card.szTitle + " (" + card.szCardId + ")"
                              : card.szCardId + " (unreadable)";
    }

    private void CardDeleted(String szCardId) {
        Note("Deleted card " + szCardId + "\n");
        if (vcard != null) {                                                                        // the shown card may be the one deleted,
            vcard.Dispose();                                                                        //      and the active card may have changed:
            vcard = null;                                                                           //      reload whichever is active now
        }
        try {
            vcard = VCard.FactoryImageLoad(VCard.getActiveCardId());                                // or CMD0 if none are left
        }
        catch (VCard.VirtualCardException e) {
            Note("VirtualCardException: " + e.getMessage() + "\n");
        }
        ShowCard();
    }

    private void DeleteRefused(VCard.VirtualCardException e) {
        new AlertDialog.Builder(this)
                .setTitle(R.string.delete_forbidden_title)
                .setMessage(e.getMessage())
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    public void ExportButton(View v) {
        ExportImage();
    }

    // =================================
    // Export Cert Button
    //      write the application key's
    //      certificate (PEM) next to the
    //      JSON images, for the host.
    // =================================

    private static final String szAppCertExport = "AppCert.Cer";

    public void ExportCertButton(View v) {
        String szPem = VCard.getAppPublicKey();
        if (szPem == null) {
            Print("Export cert: application key certificate unavailable\n");
            return;
        }
        File file = new File(getAppPublicDirectory(), szAppCertExport);
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(file)) {                  // replaces any earlier export
            out.write(szPem.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            Print("Export cert: " + file.getPath() + "\n");
            Print("Make .p7m files for this phone with -keyopt rsa_mgf1_md:" + VCard.getAppKeyMgf1() + "\n");
        }
        catch (IOException e) {
            Print("Export cert failed: " + e.getMessage() + "\n");
        }
    }


}
