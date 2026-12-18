package com.digitallocksmiths.ItsoHce;

import static java.lang.System.arraycopy;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.graphics.BitmapFactory;
import android.os.Build;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.NonNull;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.Key;
import java.security.SecureRandom;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import android.security.keystore.KeyInfo;
import java.security.cert.CertificateFactory;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Calendar;
import java.util.Collections;
import javax.security.auth.x500.X500Principal;
import java.nio.charset.StandardCharsets;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Scanner;

import org.jetbrains.annotations.Contract;
import org.json.JSONException;
import org.json.JSONObject;

import com.digitallocksmiths.ItsoHce.Itso.Directory;
import com.digitallocksmiths.ItsoHce.Itso.Ipe;
import com.digitallocksmiths.ItsoHce.Itso.Shell;
import com.digitallocksmiths.ItsoHce.Itso.TTLog;
import com.digitallocksmiths.ItsoHce.Itso.ValueRecord;
import com.digitallocksmiths.ItsoHce.Itso.ValueRecordGroup;
import com.digitallocksmiths.ItsoHce.VcardCmd0.Cmd0;
import com.digitallocksmiths.ItsoHce.VcardCmd2.Cmd2;
import com.digitallocksmiths.ItsoHce.VcardCmd11.Cmd11;
import com.digitallocksmiths.ItsoHce.VcardCmd12.Cmd12;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESedeKeySpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.security.auth.DestroyFailedException;

public abstract class VCard {
    private static final String TAG = "VCard";


    // =============================================================================================
    // Secure (none binary boolean)
    //

    private static final int SecInvalid = 0;
    private static final int SecTrue    = 0x25A0;
    private static final int SecFalse   = 0x7051;

    protected enum sbool {
        invalid(SecInvalid),
        True(SecTrue),
        False(SecFalse);

        private final int value;
        sbool(int value)      { this.value = value; }
        public int getValue() { return value; }
    }

    protected static class VCardIntegrityException extends Exception {
        public VCardIntegrityException(String szMsg) { super(szMsg); }
    }


    // =============================================================================================
    // Main Class behaviour
    //

    // Image Filenames/identifiers
    static final String szKeyStore   = "AndroidKeyStore";
    static final String szFileNameA  = "VCardImageA";                   // the latest image
    static final String szFileNameB  = "VCardImageB";                   // the one before: used only if A can't be read
    static final String szFileNameTmp = "VCardImage.tmp";               // a save in progress: never read
    static final String szImageKeyName = "VCardImage";                  // image key alias: <card id>.VCardImage.<age>: a new key every save
    static final int    iImageHeaderSize = 4;                           // bytes of plain age at the start of an image file
    static final String szActiveCard = "ActiveCard";                    // file in the image root holding the active card's id
    static final String szImageCipher = "AES/GCM/NoPadding";            // image file encryption
    static final int    iGcmIvSize    = 12;                             // bytes of IV at the start of an image file
    static final int    iGcmTagSize   = 16;                             // bytes of GCM tag at its end
    static final String szAppKeyAlias    = "VCard.AppRsa";              // the application key: one RSA key pair for all cards
    static final String szAppCertFile    = "AppCert.Cer";               // its certificate, in the image root
    static final String szAppCertSubject = "CN=VCard Application Key";
    static final String szAppMgf1File    = "AppKeyMgf1.Txt";            // OpenSSL name of the MGF1 digest the app key accepts: sha256 or sha1
    static final int    iRsaKeySize     = 2048;
    static final int    iRsaCertYears   = 25;                           // validity of the self-signed certificate

    // Key storage: try StrongBox first? (see GenerateStrongest)
    static final boolean fStrongBoxRsaKeys   = true;                    // application key: rarely used, so StrongBox's speed doesn't matter
    static final boolean fStrongBoxImageKeys = false;                   // image keys: used on every SELECT and save. StrongBox is too slow
                                                                        //      for that (unacceptably so on a Pixel 8 Pro): they go to the TEE


    // Shared by all cards                                              // one key store and one image root per app
    private   static  String      szImageRoot;                          // each card lives in szImageRoot/<UID as hex>/
    private   static  KeyStore    keyStore;                             // The key storage for the images: a new key per save; A's and B's live.

    // Image save/restore variables                                     // per card
    protected         Nvm         nvm;                                  // The memory storage for this card's image (null until first saved).
    private           boolean     fImageAValid = false;                 // loaded from A: the next save may move A to B. Not if A was unreadable.

    public            String      szFilename        = null;             // Name of the file we've read JSON stuff from.
    public            boolean     fUpdate           = false;            // FactoryImageImportP7m: true if the file updated a stored card (it had iAge)
    public            Shell       shell;

    // ==================================================
    // Image variables used in this superclass.
    // Stored and recovered from the image file vis the
    // serializer functions.
    private         int         iAge = 0;                               // age of this file ( monotonic counter or updates.)
    protected       byte[]      baShell = new byte[24];                 //
    protected       byte[]      baName  = new byte[32];                 // space for the name of the card.
    protected       byte[]      baTitle = new byte[32];                 // space for the title of the card.
    protected       byte[]      baUID   = new byte[8];                  // the true UID of the card
    protected       byte[]      baAid   = new byte[0];                  // the ITSO AID, as delivered; empty if the import had none

    // private static final int    iShellSize    = 24;                     // size of baShell in the image.
    // private final   int         iNvmSizeSuper = 92;                     // size of the above savable data.



    // ===============================================
    // Initialize:
    //      One-off setup called by the owning application.
    //      Called on application load.
    // ===============================================
    public static void Initialize(String szImageDirectory) throws VirtualCardException {                                       // set up the key store and image storage.
        szImageRoot = szImageDirectory.endsWith(File.separator) ? szImageDirectory : szImageDirectory + File.separator;
        new File(szImageRoot).mkdirs();
        try {
            keyStore = KeyStore.getInstance(szKeyStore);
            keyStore.load(null);
        }
        catch (  CertificateException |
                 IOException |
                 KeyStoreException |
                 NoSuchAlgorithmException e ) {
            Log.d(TAG, "Key store load went tits up");
            throw new VirtualCardException("VCard: Key store load went tits up");
        }
        AppKeyEnsure();                                                                             // the app key: made on the first run, kept for ever after
    }

    // ===============================================
    // Image keys:
    //      every save of a card makes a new key, held
    //      in the AndroidKeyStore under the alias
    //      <card id>.VCardImage.<age>
    //      The age is in plain at the start of the
    //      image file, so the file names its own key
    //      wherever it is renamed to. A card has two
    //      live keys, A's and B's; the save that makes
    //      a new one deletes the others, so an old copy
    //      of an image can never be decrypted again.
    // ===============================================
    private static String KeyAlias(String szCardId, int iAge) {
        return KeyAliasPrefix(szCardId) + iAge;
    }

    private static String KeyAliasPrefix(String szCardId) {                                         // all of a card's image keys start with this
        return szCardId + "." + szImageKeyName + ".";
    }

    private static String KeyCardId(Nvm cardNvm) {                                                  // the card directory's name is the card id
        return new File(cardNvm.szImageDir).getName();
    }

    private static SecretKey getKey(String szAlias, boolean fCreate) throws VirtualCardException {  // null if absent and not created
        try {
            SecretKey key = (SecretKey) keyStore.getKey(szAlias, null);
            if ((key == null) && fCreate) {
                KeyGenerator keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, szKeyStore);
                GenerateStrongest(szAlias, fStrongBoxImageKeys, fStrongBox -> {
                    KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(szAlias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)                            // AES/GCM/NoPadding, as the image encryption will use
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setKeySize(256);
                    if (fStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) { spec.setIsStrongBoxBacked(true); }
                    keyGen.init(spec.build());
                    keyGen.generateKey();
                });
                key = (SecretKey) keyStore.getKey(szAlias, null);
                Log.d(TAG, "getKey: created " + szAlias + " in " + KeySecurityLevel(key));
                RequireSecureHardware(szAlias);                                                     // TEE at least
            }
            return key;
        }
        catch (GeneralSecurityException | ProviderException e) {
            Log.d(TAG, "getKey: " + szAlias + ": " + e.getMessage());
            throw new VirtualCardException("VCard: key access failed: " + szAlias);
        }
    }

    private static void KeyDelete(String szAlias) {
        try {
            if (keyStore.containsAlias(szAlias)) { keyStore.deleteEntry(szAlias); }
        }
        catch (KeyStoreException e) {
            Log.d(TAG, "KeyDelete: " + szAlias + ": " + e.getMessage());
        }
    }

    private static void ImageKeysPrune(String szCardId, int... aiKeep) {                            // delete the card's image keys, except those for the ages given
        String szPrefix = KeyAliasPrefix(szCardId);
        List<String> doomed = new ArrayList<>();
        try {
            for (String szAlias : Collections.list(keyStore.aliases())) {                           // collect first: don't delete while enumerating
                if (!szAlias.startsWith(szPrefix)) { continue; }
                boolean fKeep = false;
                for (int iAge : aiKeep) { if (szAlias.equals(KeyAlias(szCardId, iAge))) { fKeep = true; } }
                if (!fKeep) { doomed.add(szAlias); }
            }
        }
        catch (KeyStoreException e) {
            Log.d(TAG, "ImageKeysPrune: " + szCardId + ": " + e.getMessage());
        }
        for (String szAlias : doomed) {
            KeyDelete(szAlias);
            Log.d(TAG, "ImageKeysPrune: deleted " + szAlias);
        }
    }


    // ===============================================
    // Strongest key storage:
    //      StrongBox (a separate secure chip) if the
    //      phone has one, otherwise the Keystore's
    //      default: the TEE where there is one,
    //      software where there isn't.
    //      StrongBox needs Android 9 (API 28) and must
    //      be asked for; generation throws if the
    //      phone has none or StrongBox can't make the
    //      key as specified. We then retry without it.
    //      A key's storage is fixed when it is made.
    // ===============================================
    private interface KeyMaker {
        void Make(boolean fStrongBox) throws GeneralSecurityException;                              // generate the key, in StrongBox if asked
    }

    private static void GenerateStrongest(String szAlias, boolean fTryStrongBox, KeyMaker maker) throws GeneralSecurityException {
        if (fTryStrongBox && (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)) {
            try {
                maker.Make(true);
                return;
            }
            catch (GeneralSecurityException | ProviderException e) {                                // incl. StrongBoxUnavailableException
                Log.d(TAG, "GenerateStrongest: no StrongBox for " + szAlias + ": " + e.getMessage());
                KeyDelete(szAlias);                                                                 // don't leave a half-made entry
            }
        }
        maker.Make(false);                                                                          // TEE if the phone has one, else software
    }

    // ===============================================
    // Minimum platform: a TEE.
    //      A key the Keystore could only make in
    //      software is deleted on the spot and the
    //      platform refused: see the user guide,
    //      "Key storage strength".
    // ===============================================
    private static void RequireSecureHardware(String szAlias) throws GeneralSecurityException, InsecurePlatformException {
        Key key = keyStore.getKey(szAlias, null);
        if (KeyIsHardwareBacked(key)) { return; }
        KeyDelete(szAlias);
        Log.d(TAG, "RequireSecureHardware: " + szAlias + " is software only: platform refused");
        throw new InsecurePlatformException();
    }

    private static KeyInfo getKeyInfo(Key key) throws GeneralSecurityException {                    // the Keystore's description of one of its keys
        if (key instanceof SecretKey) {
            return (KeyInfo) SecretKeyFactory.getInstance(key.getAlgorithm(), szKeyStore).getKeySpec((SecretKey) key, KeyInfo.class);
        }
        return KeyFactory.getInstance(key.getAlgorithm(), szKeyStore).getKeySpec(key, KeyInfo.class);
    }

    @SuppressWarnings("deprecation")                                                                // isInsideSecureHardware(): the only test before Android 12
    private static boolean KeyIsHardwareBacked(Key key) {                                           // TEE or StrongBox. Unknown counts as no.
        try {
            KeyInfo info = getKeyInfo(key);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                int iLevel = info.getSecurityLevel();
                return (iLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) ||
                       (iLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX)           ||
                       (iLevel == KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE);     // secure hardware of a kind Android can't name
            }
            return info.isInsideSecureHardware();
        }
        catch (GeneralSecurityException | ProviderException | NullPointerException e) {
            return false;
        }
    }

    public static class InsecurePlatformException extends VirtualCardException {                   // no TEE: this phone can't run the app
        public InsecurePlatformException() {
            super("This phone has no secure hardware (TEE) for keys, which this app requires.");
        }
    }

    @SuppressWarnings("deprecation")                                                                // isInsideSecureHardware(): the only test before Android 12
    private static String KeySecurityLevel(Key key) {                                               // where a Keystore key ended up, for the log
        try {
            KeyInfo info = getKeyInfo(key);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                switch (info.getSecurityLevel()) {
                    case KeyProperties.SECURITY_LEVEL_STRONGBOX:           return "StrongBox";
                    case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return "TEE";
                    case KeyProperties.SECURITY_LEVEL_SOFTWARE:            return "software";
                    default:                                               return "unknown storage";
                }
            }
            return info.isInsideSecureHardware() ? "secure hardware" : "software";                  // before Android 12: no finer detail
        }
        catch (GeneralSecurityException | ProviderException | NullPointerException e) {
            return "unknown storage";
        }
    }


    // ===============================================
    // Application key:
    //      one RSA 2048 key pair for the whole app,
    //      shared by every card and subclass. Held in
    //      the AndroidKeyStore under the alias
    //      VCard.AppRsa. Made by Initialize the first
    //      time the app runs and never changed or
    //      deleted after that.
    //      The Keystore self-signs a certificate for
    //      the public key; it is exported to
    //      <image root>/AppCert.Cer (PEM text).
    // ===============================================
    private static void AppKeyEnsure() throws VirtualCardException {                                // create the key pair if absent, export its certificate if absent
        String szAlias = szAppKeyAlias;
        try {
            if (!keyStore.containsAlias(szAlias)) {
                Calendar start = Calendar.getInstance();
                Calendar end   = Calendar.getInstance();
                end.add(Calendar.YEAR, iRsaCertYears);
                KeyPairGenerator keyGen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, szKeyStore);
                GenerateStrongest(szAlias, fStrongBoxRsaKeys, fStrongBox -> {
                    KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(szAlias,
                                                           KeyProperties.PURPOSE_SIGN    | KeyProperties.PURPOSE_VERIFY |
                                                           KeyProperties.PURPOSE_DECRYPT | KeyProperties.PURPOSE_ENCRYPT); // fixed at creation: can't be added later
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {                   // Android 15+ (API 35): OAEP's MGF1 may use SHA-256 too
                        spec.setMgf1Digests(KeyProperties.DIGEST_SHA256);                                   //      (older Keystores allow only SHA-1 for MGF1)
                    }
                    if (fStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) { spec.setIsStrongBoxBacked(true); }
                    keyGen.initialize(spec
                            .setKeySize(iRsaKeySize)
                            .setDigests(KeyProperties.DIGEST_SHA256)                                // signatures and OAEP
                            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1, KeyProperties.SIGNATURE_PADDING_RSA_PSS)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP, KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1)
                            .setCertificateSubject(new X500Principal(szAppCertSubject))             // a signing key gets a genuinely self-signed certificate
                            .setCertificateSerialNumber(BigInteger.valueOf(System.currentTimeMillis()))
                            .setCertificateNotBefore(start.getTime())
                            .setCertificateNotAfter(end.getTime())
                            .build());
                    keyGen.generateKeyPair();
                });
                Log.d(TAG, "AppKeyEnsure: created " + szAlias + " in " + KeySecurityLevel(keyStore.getKey(szAlias, null)));
                RequireSecureHardware(szAlias);                                                     // TEE at least, or no app key and no app
                try (FileWriter writer = new FileWriter(new File(szImageRoot, szAppMgf1File))) {    // record the MGF1 digest the key accepts: fixed now,
                    writer.write(Mgf1ForNewKey());                                                  //      even if Android is updated later
                }
            }

            File cert = new File(szImageRoot, szAppCertFile);
            if (!cert.exists()) {                                                                   // first run, or the file was removed: export it again, same key
                Certificate certificate = keyStore.getCertificate(szAlias);
                String szBase64 = Base64.encodeToString(certificate.getEncoded(), Base64.NO_WRAP);
                StringBuilder sbPem = new StringBuilder("-----BEGIN CERTIFICATE-----\n");             // PEM: Base64 DER in 64 character lines
                for (int i = 0; i < szBase64.length(); i += 64) {
                    sbPem.append(szBase64, i, Math.min(i + 64, szBase64.length())).append('\n');
                }
                sbPem.append("-----END CERTIFICATE-----\n");
                try (FileOutputStream out = new FileOutputStream(cert)) {
                    out.write(sbPem.toString().getBytes(StandardCharsets.US_ASCII));
                }
                Log.d(TAG, "AppKeyEnsure: exported " + cert.getName());
            }
        }
        catch (GeneralSecurityException | ProviderException | IOException e) {
            Log.d(TAG, "AppKeyEnsure: " + szAlias + ": " + e.getMessage());
            throw new VirtualCardException("VCard: RSA key creation failed: " + szAlias);
        }
    }

    // ===============================================
    // getAppPublicKey:
    //      the application key's certificate file
    //      (PEM text), which carries its public key.
    //      null if it cannot be read.
    // ===============================================
    public static String getAppPublicKey() {
        File cert = new File(szImageRoot, szAppCertFile);
        try (Scanner scanner = new Scanner(cert, "US-ASCII")) {
            return scanner.useDelimiter("\\A").hasNext() ? scanner.next() : null;
        }
        catch (IOException e) {
            Log.d(TAG, "getAppPublicKey: " + e.getMessage());
            return null;
        }
    }

    // ===============================================
    // getAppKeyMgf1:
    //      the MGF1 digest, as OpenSSL names it
    //      (sha256 or sha1), that a .p7m for this
    //      phone must use with RSA-OAEP. Fixed when
    //      the app key was made: SHA-256 needs
    //      Android 15 at that moment.
    // ===============================================
    public static String getAppKeyMgf1() {
        try (BufferedReader reader = new BufferedReader(new FileReader(new File(szImageRoot, szAppMgf1File)))) {
            String sz = reader.readLine();
            if ((sz != null) && !sz.trim().isEmpty()) { return sz.trim(); }
        }
        catch (IOException e) {
            Log.d(TAG, "getAppKeyMgf1: " + e.getMessage());
        }
        return Mgf1ForNewKey();                                                                     // no record: what a key made now would accept
    }

    private static String Mgf1ForNewKey() {                                                         // mirrors the setMgf1Digests test in AppKeyEnsure
        return (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) ? "sha256" : "sha1";
    }

    protected static PrivateKey AppPrivateKey() {                                                   // for the subclasses: a Keystore handle, the key itself never leaves it
        try {
            return (PrivateKey) keyStore.getKey(szAppKeyAlias, null);
        }
        catch (GeneralSecurityException e) {
            Log.d(TAG, "AppPrivateKey: " + e.getMessage());
            return null;
        }
    }




    // ===============================================
    // base class constructor:
    //      Every card owns its shell.
    //
    // ===============================================
    public VCard(byte[] baShell) throws VirtualCardException {                                // constructor invoked via subclass.
        this.baShell = baShell;
        this.shell   = new Shell(baShell);
        setTitle("Uninitialized Card Image");
    }

    private static VCard Construct(byte[] baShell) throws VirtualCardException {                    // create the sub-class for this shell's FVC
        switch (new Shell(baShell).getFvc()) {
            case 0x02:  return new Cmd2(baShell);
            case 0x0B:  return new Cmd11(baShell);
            case 0x0C:  return new Cmd12(baShell);
            default:    return new Cmd0();
        }
    }


    // ===============================================
    // Card identity:
    //      A card is identified by its UID as a hex
    //      string.
    // ===============================================
    public String getCardId() {
        //byte[] baUid = getUid();
        return HexString(baUID);
    }

    public int getImageAge() {                                                                      // the stored image's age: +1 on every save, 0 if never saved
        return iAge;
    }

    // ===============================================
    // Host certificate:
    //      the host's public key is built into the
    //      app as the Java resource /HostCert.Cer
    //      (see app/build.gradle.kts: it can be
    //      replaced at build time). Shared by all cards.
    // ===============================================
    static final String szHostCertResource = "/HostCert.Cer";

    public static String getHostPublicKey() {                                                       // the certificate file's contents, null if absent
        try (InputStream in = VCard.class.getResourceAsStream(szHostCertResource)) {
            if (in == null) { return null; }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] baChunk = new byte[1024];
            for (int n; (n = in.read(baChunk)) > 0; ) { out.write(baChunk, 0, n); }
            return out.toString("US-ASCII");
        }
        catch (IOException e) {
            Log.d(TAG, "getHostPublicKey: " + e.getMessage());
            return null;
        }
    }

    protected static PublicKey HostPublicKey() {                                                    // the key itself, for the subclasses; null if absent or unreadable
        java.security.cert.X509Certificate cert = HostCertificate();
        return (cert == null) ? null : cert.getPublicKey();
    }

    private static java.security.cert.X509Certificate HostCertificate() {                           // the parsed host certificate; null if absent or unreadable
        try (InputStream in = VCard.class.getResourceAsStream(szHostCertResource)) {
            if (in == null) { return null; }
            return (java.security.cert.X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
        catch (IOException | GeneralSecurityException e) {
            Log.d(TAG, "HostCertificate: " + e.getMessage());
            return null;
        }
    }

    private static String HexString(byte[] ba) {
        StringBuilder sb = new StringBuilder();
        for (byte b : ba) { sb.append(String.format("%02X", b)); }
        return sb.toString();
    }


    // ===============================================
    // FactoryLoadImage:
    //      read the card's encrypted image file then
    //      create and return the appropriate sub-class.
    //      A missing or unreadable card gives CMD0.
    // ===============================================
    public static VCard FactoryImageLoad(String szCardId) throws VirtualCardException {             // power up card
        if (szCardId != null) {
            DeleteTokenVoid(szCardId);                                                              // in use now (e.g. the service's SELECT): no pending delete
            File dir = new File(szImageRoot + szCardId);
            if (dir.isDirectory()) {                                                                // don't let Nvm create a directory for an unknown card
                VCard vc = ImageLoad(new Nvm(dir.getPath()));
                if (vc != null) { return vc; }
            }
        }
        return new Cmd0();
    }

    // ===============================================
    // Image files:
    //      A is the latest image, B the one before.
    //      A load reads A, and B only if A is missing,
    //      fails to decrypt or fails to parse.
    //      A save writes the new image, under a new
    //      key, to a temporary file, then renames A to
    //      B and the temporary file to A, then deletes
    //      the keys neither names (see
    //      FileWriteEncryptedBuffer).
    // ===============================================
    private static final short[] aImageOrder = { Shadow.A, Shadow.B };                              // the order a load tries the files in

    private static VCard ImageLoad(Nvm cardNvm) {                                                   // null if neither A nor B holds a valid image
        int[] aiAge = new int[1];
        for (short AorB : aImageOrder) {
            ByteBuffer buffer = FileReadEncryptedBuffer(cardNvm, AorB, aiAge);
            if (buffer == null) { continue; }
            try {
                int    iAgeFile = aiAge[0];                                                         // the image's age, from its file's header
                byte[] baShell  = DeserializeByteArray(buffer);                                     // We need the Shell to know what version of VCard subclass to build.
                VCard  vc       = Construct(baShell);                                               //      the shell picks the subclass
                vc.baShell = baShell;                                                               //      now fill in its interesting stuff.
                vc.ImageParse(buffer);
                vc.nvm          = cardNvm;
                vc.iAge         = iAgeFile;
                vc.fImageAValid = (AorB == Shadow.A);
                return vc;
            }
            catch (Exception e) {
                Log.d(TAG, "ImageLoad: image " + ImageFileName(AorB) + " parser failed");           // in development, we use 'get' exceptions to recognize faulty images
            }
        }
        return null;
    }

    protected void ImageReload() {                                                                  // unchanged if neither A nor B can be read
        int[] aiAge = new int[1];
        for (short AorB : aImageOrder) {
            ByteBuffer buffer = FileReadEncryptedBuffer(nvm, AorB, aiAge);
            if (buffer == null) { continue; }
            try {
                int iAgeFile = aiAge[0];                                                            // the image's age, from its file's header
                baShell      = DeserializeByteArray(buffer);                                        //      now fill in its interesting stuff.
                ImageParse(buffer);
                iAge         = iAgeFile;
                fImageAValid = (AorB == Shadow.A);
                return;
            }
            catch (Exception e) {
                Log.d(TAG, "ImageReload: image " + ImageFileName(AorB) + " parser failed");         // in development, we use 'get' exceptions to recognize faulty images
            }
        }
    }

    private void ImageParse(ByteBuffer buffer) throws Exception {                                   // the rest of an image, after its age and shell
        baName  = DeserializeByteArray(buffer);                                                     //                  Name;
        baTitle = DeserializeByteArray(buffer);                                                     //                  Title;
        baUID   = DeserializeByteArray(buffer);                                                     //                  baUID;
        baAid   = DeserializeByteArray(buffer);                                                     //                  baAid;
        ImageDeserialize(buffer);                                                                //                  CM image data
    }

    private static String ImageFileName(short AorB) {
        switch (AorB) {
            case Shadow.A:  return szFileNameA;
            case Shadow.B:  return szFileNameB;
            default:        throw new IllegalStateException("ImageFileName: Unexpected value: " + AorB);
        }
    }


    // ===============================================
    // ImageSave:
    //      serialize the current image,
    //      encrypt it under a new key and save it as A,
    //      the previous A becoming B.
    //      The new age is one more than any the card
    //      has, in memory or in its files, so a new
    //      key alias is never one already in use.
    //      For VCard and its subclasses only: a card
    //      saves when its data is final (e.g. a
    //      CMD11 COMMIT), never on wake-up or close.
    // ===============================================
    protected void ImageSave() throws VirtualCardException {
        if (nvm == null) { nvm = new Nvm(szImageRoot + getCardId()); }                              // first save: the card's directory is named by its UID
        int iAgeNew = Math.max(iAge, Math.max(FileAge(nvm, Shadow.A), FileAge(nvm, Shadow.B))) + 1;
        int iImageSize = SerializeOverhead + baShell.length +                                       // baShell (the age is in the file header)
                         SerializeOverhead + baName.length +                                        // baName
                         SerializeOverhead + baTitle.length +                                       // baTitle
                         SerializeOverhead + baUID.length +                                         // baUID
                         SerializeOverhead + baAid.length +                                         // baAid
                         getImageSize();                                                           // CM specific image size
        ByteBuffer buffer = ByteBuffer.allocate(iImageSize);                                        // accumulator for the saved image  super+sub+crc
        SerializeByteArray(buffer, baShell);                                                        // Add super's elements first.  baShell.
        SerializeByteArray(buffer,baName);                                                          //                              baName.
        SerializeByteArray(buffer,baTitle);                                                         //                              baTitle.
        SerializeByteArray(buffer, baUID);                                                          //                              baUID.
        SerializeByteArray(buffer, baAid);                                                          //                              baAid.
        ImageSerialize(buffer);                                                                    // next let the subclass serialize its image
        FileWriteEncryptedBuffer(nvm, buffer, iAgeNew, fImageAValid);                               // A goes to B only if it holds the image this card came from
        iAge         = iAgeNew;
        fImageAValid = true;
    }

    // ===============================================
    // ImageImportJsonObject:
    //      build, parse and store a card from its JSON
    //      description, once FactoryImageImportP7m has
    //      decrypted and verified it. Refused if a card
    //      with the same UID is already stored: it must
    //      be deleted first (Delete), so its DeletePolicy
    //      cannot be bypassed by an import.
    //      A JSON with an "iAge" member is an update to
    //      a stored card instead: see ImageUpdateJsonObject.
    //      Cards are only ever imported signed and
    //      encrypted: there is no plain JSON import.
    // ===============================================
    private static VCard ImageImportJsonObject(JSONObject jsonCardImage, String szSourceName) throws VirtualCardException {
        if (jsonCardImage.has("iAge")) {
            return ImageUpdateJsonObject(jsonCardImage, szSourceName);
        }
        byte[] baUid = DecodeJsonByteArray(jsonCardImage, "baUID");
        if (baUid == null || baUid.length == 0) {
            throw new VirtualCardException("Import " + szSourceName + ": no baUID");
        }
        String szCardId = HexString(baUid);
        if (new File(szImageRoot + szCardId).isDirectory()) {                                       // outside the try: its catch would hide this message
            throw new VirtualCardException("Import " + szSourceName + ": card " + szCardId
                    + " is already stored. Delete it before importing its replacement");
        }
        try {
            VCard vc = Construct(DecodeJsonByteArray(jsonCardImage, "baShell"));                    // Create the appropriate sub-class
            vc.setName(jsonCardImage.getString("szName"));
            vc.setTitle(jsonCardImage.getString("szTitle"));
            vc.baUID = DecodeJsonByteArray(jsonCardImage, "baUID");
            byte[] baAid = DecodeJsonByteArray(jsonCardImage, "baAid");                             // optional: null, or absent, means none
            vc.baAid = (baAid != null) ? baAid : new byte[0];
            vc.JsonParse(jsonCardImage);                                                           // let it parse itself

            vc.nvm = new Nvm(szImageRoot + vc.getCardId());                                         // parsing went well: create this UID's directory
            ImageKeysPrune(vc.getCardId());                                                         // any stray keys for this UID go: the new image gets a fresh one
            vc.ImageSave();                                                                         // Now save the new one.

            vc.szFilename = szSourceName;
            return vc;
        }
        catch (Exception e) {
            throw new VirtualCardException("Error parsing Json: " + szSourceName);
        }
    }

    // An update may change a card's shell, its expiry date for one, but not what the card is
    //      built around: its length, its FVC (which picks the subclass), and B, S and E (the
    //      card's layout; E sizes the directory). null if acceptable; otherwise what differs,
    //      for the message.
    private static String ShellUpdateRefusal(byte[] baShellCard, byte[] baShellUpdate) {
        if (baShellUpdate.length != baShellCard.length) { return "has a different length from"; }
        Shell card   = new Shell(baShellCard);
        Shell update = new Shell(baShellUpdate);
        if (update.getLength() != card.getLength())     { return "has a different LEN from";   }
        if (update.getFvc()    != card.getFvc())        { return "has a different FVC from";   }
        if (update.getB()      != card.getB())          { return "has a different B from";     }
        if (update.getS()      != card.getS())          { return "has a different S from";     }
        if (update.getE()      != card.getE())          { return "has a different E from";     }
        return null;
    }

    // ===============================================
    // ImageUpdateJsonObject:
    //      merge an update into a stored card. The JSON
    //      names the card (baUID) and the image age it
    //      was made for (iAge). The update is refused,
    //      and nothing stored, if:
    //          there is no such card;
    //          the card's age is not iAge: it has been
    //              saved since the update was made, so
    //              the update is out of date;
    //          baShell is given and differs from the card's
    //              in length, FVC, B, S or E (other
    //              changes, such as the expiry date, are
    //              taken);
    //          the JSON does not parse.
    //      Members present in the JSON replace the card's;
    //      absent ones are kept. The save makes it one
    //      age older, under a new image key, as any
    //      save does.
    // ===============================================
    private static VCard ImageUpdateJsonObject(JSONObject jsonCardImage, String szSourceName) throws VirtualCardException {
        byte[] baUid = DecodeJsonByteArray(jsonCardImage, "baUID");
        if (baUid == null || baUid.length == 0) {
            throw new VirtualCardException("Update " + szSourceName + ": no baUID to say which card to update");
        }
        String szCardId = HexString(baUid);
        File   dir      = new File(szImageRoot + szCardId);
        VCard  vc       = dir.isDirectory() ? ImageLoad(new Nvm(dir.getPath())) : null;            // don't let Nvm create a directory for an unknown card
        if (vc == null) {
            throw new VirtualCardException("Update " + szSourceName + ": there is no card " + szCardId + " to update");
        }

        boolean fDone = false;
        try {
            int iAgeUpdate = jsonCardImage.getInt("iAge");
            if (iAgeUpdate != vc.iAge) {
                throw new VirtualCardException("Update " + szSourceName + " is out of date: it was made for image age "
                        + iAgeUpdate + ", but card " + szCardId + " is at age " + vc.iAge);
            }

            byte[] baShellUpdate = DecodeJsonByteArray(jsonCardImage, "baShell");                   // optional: e.g. a new expiry date
            if (baShellUpdate != null && baShellUpdate.length > 0) {
                String szWhy = ShellUpdateRefusal(vc.baShell, baShellUpdate);
                if (szWhy != null) {
                    throw new VirtualCardException("Update " + szSourceName + ": its baShell " + szWhy + " card " + szCardId + "'s");
                }
                vc.baShell = baShellUpdate;                                                         // accepted: the rest of the shell may change
                vc.shell   = new Shell(baShellUpdate);
            }
            if (jsonCardImage.has("szName"))  { vc.setName(jsonCardImage.getString("szName"));   }
            if (jsonCardImage.has("szTitle")) { vc.setTitle(jsonCardImage.getString("szTitle")); }
            if (jsonCardImage.has("baAid"))   { vc.baAid = DecodeJsonByteArray(jsonCardImage, "baAid"); }   // null clears it
            vc.JsonMerge(jsonCardImage);                                                           // the subclass merges its members

            vc.ImageSave();                                                                         // age + 1, as A: the old A becomes B
            vc.szFilename = szSourceName;
            vc.fUpdate    = true;
            fDone = true;
            return vc;
        }
        catch (VirtualCardException e) {
            throw e;
        }
        catch (Exception e) {
            throw new VirtualCardException("Update " + szSourceName + ": error parsing Json");
        }
        finally {
            if (!fDone) { vc.Dispose(); }                                                           // refused: scrub the loaded card's secrets
        }
    }


    // ===============================================
    // FactoryImageImportP7m:
    //      import a card: its JSON description arrives
    //      in a CMS (.p7m) file, signed by the host key,
    //      then encrypted to the application key.
    //          EnvelopedData   RSA-OAEP (SHA-256) key
    //                          transport to AppCert,
    //                          AES content encryption
    //            SignedData    one signer: HostCert;
    //                          content encapsulated
    //              JSON card image
    //      DER, or PEM (-----BEGIN CMS/PKCS7-----).
    //      Nothing is stored unless the file decrypts,
    //      the host signature verifies, and the JSON
    //      parses.
    // ===============================================
    public static VCard FactoryImageImportP7m(String szP7mFilename) throws VirtualCardException {
        File   file   = new File(szP7mFilename);
        byte[] baFile = FileReadAll(file);

        byte[] baSigned = P7mDecrypt(PemToDer(baFile), file.getName());                             // EnvelopedData -> SignedData
        byte[] baJson   = P7mVerify(baSigned, file.getName());                                      // SignedData    -> JSON, signed by the host
        Scrub(baSigned);
        try {
            JSONObject jsonCardImage = new JSONObject(new String(baJson, StandardCharsets.UTF_8));
            return ImageImportJsonObject(jsonCardImage, file.getName());
        }
        catch (JSONException e) {
            throw new VirtualCardException("Error parsing Json: " + file.getName());
        }
        finally {
            Scrub(baJson);                                                                          // the card's secrets in clear
        }
    }

    private static final java.security.Provider bcProvider = new org.bouncycastle.jce.provider.BouncyCastleProvider();  // used by instance, never registered:
                                                                                                    //      Android has its own cut-down "BC"

    private static byte[] FileReadAll(File file) throws VirtualCardException {                      // a whole file; a plain stream, as java.nio.file needs Android 8
        try (InputStream in = new java.io.FileInputStream(file)) {
            return StreamReadAll(in);
        }
        catch (IOException e) {
            throw new VirtualCardException("Error opening file: " + file.getName());
        }
    }

    private static byte[] StreamReadAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] baChunk = new byte[4096];
        for (int n; (n = in.read(baChunk)) > 0; ) { out.write(baChunk, 0, n); }
        return out.toByteArray();
    }

    private static byte[] PemToDer(byte[] baFile) {                                                 // PEM armoured CMS -> DER; DER passes straight through
        String szText = new String(baFile, StandardCharsets.US_ASCII);
        int iBegin = szText.indexOf("-----BEGIN ");
        if (iBegin < 0) { return baFile; }
        int iBody = szText.indexOf('\n', iBegin);
        int iEnd  = szText.indexOf("-----END ", iBody);
        if ((iBody < 0) || (iEnd < 0)) { return baFile; }
        return Base64.decode(szText.substring(iBody + 1, iEnd), Base64.DEFAULT);
    }

    private static byte[] P7mDecrypt(byte[] baCms, String szName) throws VirtualCardException {
        org.bouncycastle.cms.CMSEnvelopedData enveloped;
        try {
            enveloped = new org.bouncycastle.cms.CMSEnvelopedData(baCms);
        }
        catch (org.bouncycastle.cms.CMSException | RuntimeException e) {
            throw new VirtualCardException("Not a CMS encrypted file: " + szName);
        }

        org.bouncycastle.cms.RecipientInformation recipient;
        try {
            java.security.cert.X509Certificate appCert = (java.security.cert.X509Certificate) keyStore.getCertificate(szAppKeyAlias);
            recipient = enveloped.getRecipientInfos().get(new org.bouncycastle.cms.jcajce.JceKeyTransRecipientId(appCert));
        }
        catch (KeyStoreException e) {
            throw new VirtualCardException("Application key unavailable");
        }
        if (recipient == null) {                                                                    // made for another install, or another key
            throw new VirtualCardException("Not encrypted for this application's key: " + szName);
        }
        if (!org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_RSAES_OAEP.getId().equals(recipient.getKeyEncryptionAlgOID())) {
            throw new VirtualCardException("Key transport is not RSA-OAEP: " + szName);
        }
        OaepCheck(recipient, szName);                                                               // a clear message beats "Decryption failed"

        try {
            return recipient.getContent(new KeystoreOaepRecipient(AppPrivateKey()).setContentProvider(bcProvider));
        }
        catch (org.bouncycastle.cms.CMSException | RuntimeException e) {
            Log.d(TAG, "P7mDecrypt: " + e.getMessage());
            throw new VirtualCardException("Decryption failed: " + szName);
        }
    }

    // The file's OAEP digests against what the app key accepts: SHA-256 for OAEP itself,
    // and the MGF1 digest recorded when the key was made (getAppKeyMgf1).
    private static void OaepCheck(org.bouncycastle.cms.RecipientInformation recipient, String szName) throws VirtualCardException {
        String szMd, szMgf1;
        try {
            byte[] baParams = recipient.getKeyEncryptionAlgParams();
            org.bouncycastle.asn1.pkcs.RSAESOAEPparams oaep = (baParams == null)                    // absent: the defaults, SHA-1 throughout
                    ? new org.bouncycastle.asn1.pkcs.RSAESOAEPparams()
                    : org.bouncycastle.asn1.pkcs.RSAESOAEPparams.getInstance(org.bouncycastle.asn1.ASN1Primitive.fromByteArray(baParams));
            szMd   = OpenSslDigestName(oaep.getHashAlgorithm());
            szMgf1 = OpenSslDigestName(org.bouncycastle.asn1.x509.AlgorithmIdentifier.getInstance(oaep.getMaskGenAlgorithm().getParameters()));
        }
        catch (IOException | RuntimeException e) {
            throw new VirtualCardException("RSA-OAEP parameters unreadable: " + szName);
        }
        if (!"sha256".equals(szMd)) {
            throw new VirtualCardException("RSA-OAEP digest is " + szMd + ", must be sha256 (-keyopt rsa_oaep_md:sha256): " + szName);
        }
        String szNeeded = getAppKeyMgf1();
        if (!szNeeded.equals(szMgf1)) {
            throw new VirtualCardException("RSA-OAEP MGF1 digest is " + szMgf1 + ", but this phone's key needs " + szNeeded
                                         + ": make the file with -keyopt rsa_mgf1_md:" + szNeeded + ": " + szName);
        }
    }

    private static String OpenSslDigestName(org.bouncycastle.asn1.x509.AlgorithmIdentifier alg) {  // OpenSSL's name for a digest, for messages
        org.bouncycastle.asn1.ASN1ObjectIdentifier oid = alg.getAlgorithm();
        if (org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256.equals(oid)) { return "sha256"; }
        if (org.bouncycastle.asn1.oiw.OIWObjectIdentifiers.idSHA1.equals(oid))      { return "sha1";   }
        return oid.getId();
    }

    // Bouncy Castle recipient whose RSA-OAEP key unwrap runs in the Android Keystore:
    //      the application's private key can't leave it, so BC can't do that step itself.
    //      BC then decrypts the content with the recovered AES key.
    private static class KeystoreOaepRecipient extends org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient {
        private final PrivateKey appKey;

        KeystoreOaepRecipient(PrivateKey appKey) { super(appKey); this.appKey = appKey; }

        @Override
        protected Key extractSecretKey(org.bouncycastle.asn1.x509.AlgorithmIdentifier keyEncryptionAlgorithm,
                                       org.bouncycastle.asn1.x509.AlgorithmIdentifier encryptedKeyAlgorithm,
                                       byte[] baEncryptedKey) throws org.bouncycastle.cms.CMSException {
            byte[] baKey = null;
            try {
                org.bouncycastle.asn1.pkcs.RSAESOAEPparams oaep =
                        org.bouncycastle.asn1.pkcs.RSAESOAEPparams.getInstance(keyEncryptionAlgorithm.getParameters());
                String szMd   = DigestName(oaep.getHashAlgorithm());
                String szMgf1 = DigestName(org.bouncycastle.asn1.x509.AlgorithmIdentifier.getInstance(oaep.getMaskGenAlgorithm().getParameters()));
                Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");                          // Android routes a Keystore key to the Keystore
                cipher.init(Cipher.DECRYPT_MODE, appKey,
                        new javax.crypto.spec.OAEPParameterSpec(szMd, "MGF1", new java.security.spec.MGF1ParameterSpec(szMgf1),
                                                                 javax.crypto.spec.PSource.PSpecified.DEFAULT));
                baKey = cipher.doFinal(baEncryptedKey);
                return new javax.crypto.spec.SecretKeySpec(baKey, "AES");
            }
            catch (GeneralSecurityException | ProviderException | IllegalArgumentException e) {
                throw new org.bouncycastle.cms.CMSException("RSA-OAEP unwrap failed: " + e.getMessage(), e);
            }
            finally {
                Scrub(baKey);                                                                       // SecretKeySpec holds its own copy
            }
        }

        private static String DigestName(org.bouncycastle.asn1.x509.AlgorithmIdentifier alg) throws java.security.NoSuchAlgorithmException {
            org.bouncycastle.asn1.ASN1ObjectIdentifier oid = alg.getAlgorithm();
            if (org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256.equals(oid)) { return "SHA-256"; }
            if (org.bouncycastle.asn1.oiw.OIWObjectIdentifiers.idSHA1.equals(oid))      { return "SHA-1";   }
            throw new java.security.NoSuchAlgorithmException("OAEP digest not supported: " + oid);
        }
    }

    private static byte[] P7mVerify(byte[] baSignedData, String szName) throws VirtualCardException {
        try {
            org.bouncycastle.cms.CMSSignedData signed = new org.bouncycastle.cms.CMSSignedData(baSignedData);
            if ((signed.getSignedContent() == null) ||
                !(signed.getSignedContent().getContent() instanceof byte[])) {                      // detached signature: no card inside
                throw new VirtualCardException("Signed content missing: " + szName);
            }

            java.security.cert.X509Certificate hostCert = HostCertificate();
            if (hostCert == null) { throw new VirtualCardException("Host certificate unavailable"); }

            java.util.Collection<org.bouncycastle.cms.SignerInformation> signers = signed.getSignerInfos().getSigners();
            if (signers.size() != 1) {
                throw new VirtualCardException("Expected one signer, found " + signers.size() + ": " + szName);
            }
            org.bouncycastle.cms.SignerInformation signer = signers.iterator().next();
            if (!signer.getSID().match(new org.bouncycastle.cert.jcajce.JcaX509CertificateHolder(hostCert))) {
                throw new VirtualCardException("Not signed by the host: " + szName);
            }
            if (!signer.verify(new org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder()
                                       .setProvider(bcProvider).build(hostCert))) {
                throw new VirtualCardException("Host signature invalid: " + szName);
            }
            return (byte[]) signed.getSignedContent().getContent();
        }
        catch (org.bouncycastle.cms.CMSException | org.bouncycastle.operator.OperatorCreationException |
               GeneralSecurityException | RuntimeException e) {
            Log.d(TAG, "P7mVerify: " + e.getMessage());
            throw new VirtualCardException("Host signature invalid: " + szName);
        }
    }


    // ===============================================
    // ImageExportP7m:
    //      export the card for the host: the mirror
    //      of FactoryImageImportP7m. Its JSON description,
    //      with the image age as "iAge", is signed by
    //      the application key, then encrypted to the
    //      host key.
    //          EnvelopedData   RSA-OAEP (SHA-256, MGF1
    //                          SHA-256) key transport
    //                          to HostCert, AES-256-CBC
    //                          content encryption
    //            SignedData    one signer: AppCert,
    //                          its certificate included;
    //                          content encapsulated
    //              JSON card image, with iAge
    //      Written, DER, as <UID>_<iAge>.json.p7m in
    //      szDirectory. Returns the file's path.
    // ===============================================
    public String ImageExportP7m(String szDirectory) throws VirtualCardException {
        String szName   = getCardId() + "_" + iAge + ".json.p7m";
        byte[] baJson   = null;
        byte[] baSigned = null;
        try {
            JSONObject jsonCardImage = new JSONObject();                                            // Android's JSONObject keeps insertion order: the
            jsonCardImage.put ("iAge", iAge);                                                       //      members are put in the import files' order.
            jsonCardImage.put ("szName", getName());                                                // iAge (export only) the age an update made from this must name
            jsonCardImage.put ("szTitle", getTitle());
            EncodeJsonByteArray(jsonCardImage, "baUID", baUID);
            EncodeJsonByteArray(jsonCardImage, "baAid", baAid);                                     // null if the card has none
            EncodeJsonByteArray(jsonCardImage, "baShell", baShell);
            JsonExport(jsonCardImage);                                                              // then the subclass's, in its import order
            baJson = jsonCardImage.toString().getBytes(StandardCharsets.UTF_8);
        }
        catch (JSONException e) {
            throw new VirtualCardException("Error exporting Json: " + szName);
        }

        try {
            baSigned     = P7mSign(baJson, szName);                                                 // JSON      -> SignedData, by the app
            byte[] baCms = P7mEncrypt(baSigned, szName);                                            // SignedData -> EnvelopedData, for the host
            File file = new File(szDirectory, szName);
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(file)) {               // replaces an earlier export of the same age
                out.write(baCms);
            }
            catch (IOException e) {
                throw new VirtualCardException("Error writing file: " + file.getPath());
            }
            return file.getPath();
        }
        finally {
            Scrub(baJson);                                                                          // the card's secrets in clear
            Scrub(baSigned);                                                                        //      and still readable inside the signature
        }
    }

    // Sign with the application key, which never leaves the Keystore: no provider is named, so
    //      Android routes the signature to the Keystore. SHA-256 with PKCS#1 v1.5, as OpenSSL's
    //      cms -sign makes. The app's certificate goes in the file, for the host to check it.
    private static byte[] P7mSign(byte[] baContent, String szName) throws VirtualCardException {
        try {
            java.security.cert.X509Certificate appCert = (java.security.cert.X509Certificate) keyStore.getCertificate(szAppKeyAlias);
            PrivateKey appKey = AppPrivateKey();
            if (appCert == null || appKey == null) { throw new VirtualCardException("Application key unavailable"); }

            org.bouncycastle.operator.ContentSigner signer =
                    new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withRSA").build(appKey);
            org.bouncycastle.cms.CMSSignedDataGenerator gen = new org.bouncycastle.cms.CMSSignedDataGenerator();
            gen.addSignerInfoGenerator(new org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder(
                    new org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder().setProvider(bcProvider).build())
                    .build(signer, appCert));
            gen.addCertificate(new org.bouncycastle.cert.jcajce.JcaX509CertificateHolder(appCert));
            return gen.generate(new org.bouncycastle.cms.CMSProcessableByteArray(baContent), true).getEncoded();   // true: content encapsulated
        }
        catch (org.bouncycastle.cms.CMSException | org.bouncycastle.operator.OperatorCreationException |
               GeneralSecurityException | IOException | RuntimeException e) {
            Log.d(TAG, "P7mSign: " + e.getMessage());
            throw new VirtualCardException("Signing failed: " + szName);
        }
    }

    // Encrypt to the host's certificate: RSA-OAEP with SHA-256, and SHA-256 for MGF1 too (the
    //      host is not bound by the Keystore's MGF1 limits), and AES-256-CBC for the content.
    private static byte[] P7mEncrypt(byte[] baContent, String szName) throws VirtualCardException {
        java.security.cert.X509Certificate hostCert = HostCertificate();
        if (hostCert == null) { throw new VirtualCardException("Host certificate unavailable"); }
        try {
            org.bouncycastle.asn1.x509.AlgorithmIdentifier sha256 = new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                    org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256, org.bouncycastle.asn1.DERNull.INSTANCE);
            org.bouncycastle.asn1.x509.AlgorithmIdentifier oaep = new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                    org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_RSAES_OAEP,
                    new org.bouncycastle.asn1.pkcs.RSAESOAEPparams(sha256,
                            new org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_mgf1, sha256),
                            org.bouncycastle.asn1.pkcs.RSAESOAEPparams.DEFAULT_P_SOURCE_ALGORITHM));

            org.bouncycastle.cms.CMSEnvelopedDataGenerator gen = new org.bouncycastle.cms.CMSEnvelopedDataGenerator();
            gen.addRecipientInfoGenerator(new org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator(hostCert, oaep)
                    .setProvider(bcProvider));
            return gen.generate(new org.bouncycastle.cms.CMSProcessableByteArray(baContent),
                                new org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder(org.bouncycastle.cms.CMSAlgorithm.AES256_CBC)
                                        .setProvider(bcProvider).build())
                      .getEncoded();
        }
        catch (org.bouncycastle.cms.CMSException | GeneralSecurityException | IOException | RuntimeException e) {
            Log.d(TAG, "P7mEncrypt: " + e.getMessage());
            throw new VirtualCardException("Encryption for the host failed: " + szName);
        }
    }


    // =============================================================================================
    // Card graphic
    //      A picture of the card for the GUI: a WebP image, signed by the host.
    //          <card id>.webp.p7m          the host's file: SignedData, one signer
    //                                      (HostCert), the WebP encapsulated. Not
    //                                      encrypted: card art is not secret.
    //          <root>/<card id>/CardGraphic.webp   where it is kept
    //      The file name says which card it is for. It is not covered by the
    //      signature, so a genuine graphic could be renamed onto another card.
    //      A card without a graphic shows the placeholder, the Java resource
    //      /CardGraphicPlaceholder.png (app/src/main/resources): replace that
    //      file to change it. PNG or WebP: BitmapFactory decodes both.
    //
    static final String szGraphicFile        = "CardGraphic.webp";
    static final String szGraphicSuffix      = ".webp.p7m";
    static final String szGraphicPlaceholder = "/CardGraphicPlaceholder.png";
    static final int    iGraphicMaxSize      = 1024 * 1024;                  // a card face is tens of KB; refuse anything silly

    // ===============================================
    // setGraphic:
    //      verify a host-signed graphic and store it
    //      for the card its file name names.
    //      Returns that card's id.
    // ===============================================
    public static String setGraphic(String szSignedImageFilename) throws VirtualCardException {
        File   file   = new File(szSignedImageFilename);
        String szName = file.getName();
        if (!szName.toLowerCase(Locale.ROOT).endsWith(szGraphicSuffix)) {
            throw new VirtualCardException("Not a card graphic file (<card id>" + szGraphicSuffix + "): " + szName);
        }
        String szCardId = szName.substring(0, szName.length() - szGraphicSuffix.length()).toUpperCase(Locale.ROOT);
        File   dir      = new File(szImageRoot + szCardId);
        if (!szCardId.matches("[0-9A-F]+") || !dir.isDirectory()) {                                 // only for a card we hold
            throw new VirtualCardException("No stored card " + szCardId + ": " + szName);
        }

        byte[] baImage = P7mVerify(PemToDer(FileReadAll(file)), szName);                            // signed by the host, or refused
        if (baImage.length > iGraphicMaxSize) {
            throw new VirtualCardException("Card graphic larger than " + (iGraphicMaxSize / 1024) + " KB: " + szName);
        }
        if (!IsWebP(baImage)) {
            throw new VirtualCardException("Card graphic is not a WebP image: " + szName);
        }
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inJustDecodeBounds = true;                                                          // check it decodes, without decoding it
        BitmapFactory.decodeByteArray(baImage, 0, baImage.length, options);
        if ((options.outWidth <= 0) || (options.outHeight <= 0)) {
            throw new VirtualCardException("Card graphic cannot be decoded: " + szName);
        }

        File tmp = new File(dir, szGraphicFile + ".tmp");                                           // write then rename: never half a picture
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(baImage);
        }
        catch (IOException e) {
            throw new VirtualCardException("Error writing card graphic: " + szCardId);
        }
        if (!tmp.renameTo(new File(dir, szGraphicFile))) {
            throw new VirtualCardException("Error storing card graphic: " + szCardId);
        }
        Log.d(TAG, "setGraphic: " + szCardId + " " + options.outWidth + " x " + options.outHeight);
        return szCardId;
    }

    // ===============================================
    // getGraphic:
    //      the card's picture, as image file bytes
    //      for BitmapFactory.decodeByteArray: its
    //      graphic if it has one, else the
    //      placeholder. null only if the placeholder
    //      resource is missing too.
    // ===============================================
    public static byte[] getGraphic(String szCardId) {
        if (szCardId != null) {
            File file = new File(szImageRoot + szCardId, szGraphicFile);
            if (file.isFile()) {
                try (InputStream in = new java.io.FileInputStream(file)) {
                    return StreamReadAll(in);
                }
                catch (IOException e) {
                    Log.d(TAG, "getGraphic: " + szCardId + ": " + e.getMessage());                  // fall back to the placeholder
                }
            }
        }
        try (InputStream in = VCard.class.getResourceAsStream(szGraphicPlaceholder)) {
            return (in == null) ? null : StreamReadAll(in);
        }
        catch (IOException e) {
            Log.d(TAG, "getGraphic: placeholder: " + e.getMessage());
            return null;
        }
    }

    private static boolean IsWebP(byte[] ba) {                                                      // "RIFF" <size> "WEBP"
        return (ba.length >= 12) &&
               (ba[0] == 'R') && (ba[1] == 'I') && (ba[2]  == 'F') && (ba[3]  == 'F') &&
               (ba[8] == 'W') && (ba[9] == 'E') && (ba[10] == 'B') && (ba[11] == 'P');
    }


    // =============================================================================================
    // Card store
    //      szImageRoot/<card id>/VCardImageA|B     one directory per card
    //      szImageRoot/ActiveCard                  id of the card the service presents
    //

    public static class CardInfo {                                                                  // what the card stack needs
        public final String  szCardId;
        public final String  szName;
        public final String  szTitle;
        public final boolean fReadable;                                                             // false: neither A nor B can be read; name and title unknown
        CardInfo(String szCardId, String szName, String szTitle, boolean fReadable) {
            this.szCardId = szCardId; this.szName = szName; this.szTitle = szTitle; this.fReadable = fReadable;
        }
    }

    public static ArrayList<CardInfo> getCardList() {                                               // the readable stored cards, in id order
        return getCardList(false);
    }

    public static ArrayList<CardInfo> getCardList(boolean fUnreadable) {                            // fUnreadable: unreadable cards too, so they can be deleted
        ArrayList<CardInfo> cards = new ArrayList<>();
        File[] dirs = new File(szImageRoot).listFiles(File::isDirectory);
        if (dirs == null) { return cards; }
        Arrays.sort(dirs);
        for (File dir : dirs) {
            CardInfo info = ImagePeek(dir.getName());
            if      (info != null) { cards.add(info); }
            else if (fUnreadable)  { cards.add(new CardInfo(dir.getName(), "Unreadable card", "", false)); }
        }
        return cards;
    }

    private static CardInfo ImagePeek(String szCardId) {                                            // read just the name and title, no secrets
        Nvm cardNvm = new Nvm(szImageRoot + szCardId);
        int[] aiAge = new int[1];
        for (short AorB : aImageOrder) {                                                            // A, or B if A can't be read
            ByteBuffer buffer = FileReadEncryptedBuffer(cardNvm, AorB, aiAge);
            if (buffer == null) { continue; }
            try {
                DeserializeByteArray(buffer);                                                       // the shell
                byte[] baName  = DeserializeByteArray(buffer);
                byte[] baTitle = DeserializeByteArray(buffer);
                return new CardInfo(szCardId, new String(baName,  StandardCharsets.UTF_8).trim(),
                                              new String(baTitle, StandardCharsets.UTF_8).trim(), true);
            }
            catch (Exception e) {
                Log.d(TAG, "ImagePeek: image " + ImageFileName(AorB) + " parser failed");
            }
        }
        return null;
    }

    public static String getActiveCardId() {                                                        // null if none chosen yet
        try (BufferedReader reader = new BufferedReader(new FileReader(szImageRoot + szActiveCard))) {
            String szCardId = reader.readLine();
            return ((szCardId == null) || szCardId.trim().isEmpty()) ? null : szCardId.trim();
        }
        catch (IOException e) {
            return null;
        }
    }

    public static void setActiveCardId(String szCardId) throws VirtualCardException {               // write then rename, so a reader never sees half a file
        File tmp = new File(szImageRoot + szActiveCard + ".tmp");
        try (FileWriter writer = new FileWriter(tmp)) {
            writer.write(szCardId);
        }
        catch (IOException e) {
            throw new VirtualCardException("Error writing active card");
        }
        if (!tmp.renameTo(new File(szImageRoot + szActiveCard))) {
            throw new VirtualCardException("Error setting active card");
        }
    }

    // =============================================================================================
    // Card deletion
    //      The subclass decides whether its image may be deleted (DeleteCheck).
    //      ImageDelete(id) deletes an OK card at once (returns 0), refuses a
    //      FORBID card (throws), and for an ASK card returns a token. The
    //      caller asks the user, then calls ImageDelete(id, token) to finish.
    //      Loading the card for use (FactoryImageLoad, as the service does on
    //      SELECT) voids its token, so a card that may have changed while the
    //      user was asked is not deleted.
    //      A card that cannot be read (neither A nor B decrypts and parses,
    //      e.g. its key is lost) has no policy to ask, and could otherwise
    //      never be deleted, nor its UID imported again. It is treated as ASK:
    //      the user always confirms. Anyone able to make a card unreadable can
    //      already delete its files, so this opens nothing new.
    //
    public enum DeletePolicy {
        OK,                                                                                         // delete without asking
        ASK,                                                                                        // not empty: the caller must confirm, with a token
        FORBID                                                                                      // never: ImageDelete throws
    }

    private static final SecureRandom random = new SecureRandom();
    private static String szDeleteCardId;                                                           // the card awaiting confirmation, if any
    private static long   lDeleteToken;                                                             //      and its token; 0: none

    public static synchronized long ImageDelete(String szCardId) throws VirtualCardException {      // 0: deleted; else a token: confirm, then ImageDelete(id, token)
        File dir = (szCardId == null) ? null : new File(szImageRoot + szCardId);                    // szCardId: a stored card's id, as getCardList gives
        if ((dir == null) || !dir.isDirectory()) {                                                  // no id (e.g. the CMD0 stand-in), or no such card
            throw new VirtualCardException("There is no stored card to delete.");
        }
        VCard        card = ImageLoad(new Nvm(dir.getPath()));                                      // the subclass decides, so load the card to ask it
        String       szCard;
        DeletePolicy policy;
        if (card == null) {                                                                         // unreadable: no policy to ask, so the user decides
            szCard = szCardId;
            policy = DeletePolicy.ASK;
        } else {
            szCard = card.getName() + ": " + card.getTitle() + " (" + szCardId + ")";
            policy = card.DeleteCheck();
            card.Dispose();                                                                         // only the policy was needed: scrub the secrets now
        }
        switch (policy) {
            case OK:
                DeleteTokenVoid(szCardId);
                ImageRemove(szCardId);
                return 0;
            case ASK:                                                                               // one confirmation pending at a time: a new one replaces it
                long lToken;
                do { lToken = random.nextLong(); } while (lToken == 0);                             // 0 means deleted, so never a token
                szDeleteCardId = szCardId;
                lDeleteToken   = lToken;
                return lToken;
            case FORBID:
            default:
                throw new VirtualCardException("Card " + szCard + " cannot be deleted.");
        }
    }

    public static synchronized void ImageDelete(String szCardId, long lToken) throws VirtualCardException {   // the user has confirmed: delete without reloading
        boolean fValid = (lToken != 0) && (lToken == lDeleteToken) && (szCardId != null) && szCardId.equals(szDeleteCardId);
        szDeleteCardId = null;                                                                      // a token is good for one try only
        lDeleteToken   = 0;
        if (!fValid) {                                                                              // wrong, used, or voided: the card may have changed
            throw new VirtualCardException("Card " + szCardId + " cannot be deleted: it may have changed while waiting for confirmation.");
        }
        ImageRemove(szCardId);
    }

    private static synchronized void DeleteTokenVoid(String szCardId) {                             // the card is in use or gone: its pending delete may not finish
        if ((szCardId != null) && szCardId.equals(szDeleteCardId)) {
            szDeleteCardId = null;
            lDeleteToken   = 0;
        }
    }

    private static void ImageRemove(String szCardId) {                                              // remove the image files, the card's directory and its keys
        File dir = new File(szImageRoot + szCardId);
        if (dir.isDirectory()) {                                                                    // it may have gone while the user was asked: then
            new Nvm(dir.getPath()).WipeDirectory();                                                 //      don't let Nvm recreate it, just tidy up below
            if (!dir.delete()) { Log.d(TAG, "ImageRemove: directory not removed"); }
        }
        ImageKeysPrune(szCardId);                                                                   // the image's keys go with it
        if (szCardId.equals(getActiveCardId())) {                                                   // the default card has gone: promote another, if any
            ArrayList<CardInfo> cards = getCardList();
            if (cards.isEmpty()) {
                if (!new File(szImageRoot + szActiveCard).delete()) { Log.d(TAG, "ImageRemove: ActiveCard not removed"); }
            } else {
                try                             { setActiveCardId(cards.get(0).szCardId); }
                catch (VirtualCardException e)  { Log.d(TAG, "ImageRemove: " + e.getMessage()); }
            }
        }
        Log.d(TAG, "ImageRemove: deleted card " + szCardId);
    }

    protected abstract int      getImageSize();                                                         // subclasses indicate their own storage volume requirements
    protected abstract void     ImageDeserialize(ByteBuffer buffer)  throws VirtualCardException;       // subclasses populate their working variables here.
    protected abstract void     ImageSerialize(ByteBuffer buffer);                                      // subclasses serialize their variables here.
    protected abstract void     JsonParse(JSONObject jsonCardImage)  throws JSONException, VirtualCardException; // parse the JSON image into the CM Image
    protected abstract void     JsonMerge(JSONObject jsonCardImage)  throws JSONException, VirtualCardException; // merge an update: present members replace, absent ones are kept
    protected abstract void     JsonExport(JSONObject jsonCardImage) throws JSONException;              // Make a Json String of the CM Image
    protected abstract void     Reset()                              throws VirtualCardException;       // Called on Reset.
    protected abstract void     Dispose();                                                              // Overwrite secrets before the instance is abandoned to the GC.
    public             void     SessionEnd() { }                                                        // The reader has gone: save anything held back (the service's card only).
    protected abstract DeletePolicy DeleteCheck();                                                      // May this card's image be deleted?
    protected abstract byte[]   Select(byte[] baAid) throws VCardIntegrityException;                    // build the FCI's A5 TLV.
    protected abstract void     Dispatch(Apdu apdu) throws Apdu.ExitException, VCardIntegrityException;  // Process the incoming APDU return via exception

    protected abstract byte[]       getShell();                                                     // the ITSO shell; empty if the card has none
    protected abstract byte[]       getDirectory();                                                 // the ITSO directory; empty if none
    protected abstract List<byte[]> getIpe();                                                       // the IPEs, one byte[] each; empty list if none
    // getVrg: one element per IPE slot, each a list of that IPE's stored VRGs (an empty list if none).
    //      IMPORTANT: where an IPE has more than one VRG, the subclass MUST list them NEWEST FIRST.
    //      getItsoVrg takes the group's header from the first, and adds the records in list order.
    protected abstract List<List<byte[]>> getVrg();
    protected abstract List<byte[]> getLog();                                                       // the log records; empty list if none

    // ===============================================
    // ITSO data, decoded:
    //      the subclass's raw bytes as ITSO objects,
    //      or null if the card has none.
    // ===============================================
    public Shell getItsoShell() {
        byte[] baShell = getShell();
        return (baShell == null || baShell.length == 0) ? null : new Shell(baShell);
    }

    public Directory getItsoDirectory() {                                                           // a directory is read through its shell,
        byte[] baDirectory = getDirectory();                                                        //      so no shell means no directory
        if (baDirectory == null || baDirectory.length == 0) return null;
        Shell shell = getItsoShell();
        return (shell == null) ? null : new Directory(shell, baDirectory);
    }

    public List<Ipe> getItsoIpe() {                                                                 // one element per IPE slot, in order:
        List<Ipe> ipes = new ArrayList<>();                                                         //      an Ipe, or null for a vacant slot;
        List<byte[]> records = getIpe();                                                            //      empty list if the card has none
        if (records == null) return ipes;
        for (byte[] baIpe : records) {                                                              // each is Entry[5] :: Body
            if (baIpe == null || baIpe.length < Directory.iENTRY_SIZE) {
                ipes.add(null);                                                                     // vacant: keep the slot's place
                continue;
            }
            ipes.add(new Ipe(Arrays.copyOfRange(baIpe, 0, Directory.iENTRY_SIZE),
                             Arrays.copyOfRange(baIpe, Directory.iENTRY_SIZE, baIpe.length)));
        }
        return ipes;
    }

    public List<ValueRecordGroup> getItsoVrg() {                                                    // one element per IPE slot, in order:
        List<ValueRecordGroup> vrgs = new ArrayList<>();                                            //      a ValueRecordGroup, or null if the slot has
        List<List<byte[]>> slots = getVrg();                                                        //      none (or its first VRG cannot be parsed);
        if (slots == null) return vrgs;                                                             //      empty list if none
        for (List<byte[]> stored : slots) {
            vrgs.add(VrgMerge(stored));                                                             // keep the slot's place
        }
        return vrgs;
    }

    // One IPE's stored VRGs into one ValueRecordGroup. getVrg lists them NEWEST FIRST, so the
    // newest gives the group its header; the value records and VGXs of all of them are added in
    // that order, newest first. A bad extra VRG is skipped.
    private static ValueRecordGroup VrgMerge(List<byte[]> stored) {
        if (stored == null || stored.isEmpty()) return null;                                        // no VRG for this IPE
        ValueRecordGroup vrg = null;
        for (byte[] baVrg : stored) {
            if (!VrgValid(baVrg)) {
                if (vrg == null) return null;                                                       // the first is bad: no group
                continue;                                                                           // an extra is bad: skip it
            }
            int    iRecords = VrgRecordsEnd(baVrg);
            byte[] baVgx    = ValueRecordGroup.HasVgx(baVrg)                                        // the rest, up to the length
                            ? Arrays.copyOfRange(baVrg, iRecords, ValueRecordGroup.Length(baVrg)) : null;
            if (vrg == null) {
                vrg = new ValueRecordGroup(Arrays.copyOfRange(baVrg, 0, ValueRecordGroup.iHEADER_SIZE), baVgx);
            } else {
                vrg.AddVgx(baVgx);                                                                  // an extra VRG: its header is dropped
            }
            for (int iOffset = ValueRecordGroup.iHEADER_SIZE; iOffset < iRecords; iOffset += ValueRecord.iSIZE) {
                vrg.AddVr(new ValueRecord(Arrays.copyOfRange(baVrg, iOffset, iOffset + ValueRecord.iSIZE)));
            }
        }
        return vrg;
    }

    // [header 2] [value records, 15 each, one per header bit] [VGX, if flagged, to the header's length] [seal]
    private static int VrgRecordsEnd(byte[] baVrg) {
        return ValueRecordGroup.iHEADER_SIZE + ValueRecordGroup.VrCount(baVrg) * ValueRecord.iSIZE;
    }

    private static boolean VrgValid(byte[] baVrg) {                                                 // does the header fit the VRG?
        if (baVrg == null || baVrg.length < ValueRecordGroup.iHEADER_SIZE) return false;
        int iLength = ValueRecordGroup.Length(baVrg);                                               // header + records + VGX, not the seal
        if (ValueRecordGroup.VrCount(baVrg) == 0 || VrgRecordsEnd(baVrg) > iLength || iLength > baVrg.length) {
            Log.w(TAG, "VrgValid: bad VRG header " + bytesToHex(Arrays.copyOfRange(baVrg, 0, ValueRecordGroup.iHEADER_SIZE)));
            return false;
        }
        return true;
    }

    public List<TTLog> getItsoLog() {                                                               // one TTLog per record; empty list if none
        List<TTLog> logs = new ArrayList<>();
        List<byte[]> records = getLog();
        if (records == null) return logs;
        for (byte[] baLog : records) {
            if (baLog != null && baLog.length > 0) logs.add(new TTLog(baLog));
        }
        return logs;
    }


 // =============================================================================================
// Helper classes and static functions
// Helper functions used by the subclasses.
//

    protected static class AuthenticationException extends Exception {                              // manages return logic for authentication failures.
        public AuthenticationException() { super(); }
    }

    public static class VirtualCardException extends Exception {                                    // our type of exception
        public VirtualCardException(String szMsg) {
            super(szMsg);
        }
    }

    // =============================================================================================


    protected static final Apdu.ExitException ApduException = new Apdu.ExitException();             // shared by all Dispatchers

    public static class Shadow {
        public static final short A                       = 1;
        public static final short B                       = 2;
    }


    protected static byte[] DecodeStringToByteArray(String szString) {                              // Sz ==> ba
        return Base64.decode(szString, Base64.DEFAULT);
    }
    protected static String EncodeByteArrayToString(byte[] baBlob) {                                // ba ==> Sz
        return Base64.encodeToString(baBlob, Base64.NO_WRAP);
    }
    protected static byte[] DecodeJsonByteArray(JSONObject szJsonCardImage, String szKey) {
        try {
            String S = szJsonCardImage.getString(szKey);
            if (S.equals("null")) {                                                                 // "null" is good base64 for [-98, -23, 101 ] !!!
                return new byte[0];
            }
            return Base64.decode(S, Base64.DEFAULT);
        }
        catch (JSONException e) {
            return null;
        }
    }

    protected static void EncodeJsonByteArray(JSONObject szJsonCardImage, String szKey, byte[] baBlob) {
        try {
            if ((baBlob == null) || baBlob.length == 0) {
                szJsonCardImage.put(szKey, JSONObject.NULL);
                return;
            }
            szJsonCardImage.put(szKey, EncodeByteArrayToString(baBlob));
        }
        catch (JSONException e) {
            return;
        }
    }




    public void   setTitle(String szTitle) { baTitle = Arrays.copyOf(szTitle.getBytes(), baTitle.length);   }  // Accessors for strings stored as fixed size byte arrays.
    public String getTitle()               { return new String(baTitle, StandardCharsets.UTF_8).trim();     }
    public void   setName(String szName)   { baName = Arrays.copyOf(szName.getBytes(), baName.length);      }
    public String getName()                { return new String(baName, StandardCharsets.UTF_8).trim();      }


    // ===============================================
    // FileReadEncryptedBuffer:
    //      Read image file A or B, decrypt it with the
    //      key its header names and convert it to a
    //      ByteBuffer. aiAge[0] gets the image's age.
    //      null if it is missing or doesn't decrypt.
    //      File = age(4) : IV(12) : ciphertext : tag(16)
    // ===============================================
    private static ByteBuffer FileReadEncryptedBuffer(Nvm cardNvm, short AorB, int[] aiAge)  {

        byte[]      baBuffer;
        SecretKey   key;

        baBuffer = cardNvm.Read(ImageFileName(AorB));                                               // Read the encrypted file
        if (baBuffer == null) {
            Log.d(TAG, "FileReadEncryptedBuffer: File not found: " + ImageFileName(AorB));
            return null;
        }
        if (baBuffer.length < iImageHeaderSize + iGcmIvSize + iGcmTagSize) {
            Log.d(TAG, "FileReadEncryptedBuffer: File too short: " + ImageFileName(AorB));
            return null;
        }
        int iAgeFile = ByteBuffer.wrap(baBuffer, 0, iImageHeaderSize).getInt();                     // plain, but authenticated: it is in the AAD
        if (iAgeFile <= 0) {
            Log.d(TAG, "FileReadEncryptedBuffer: Bad age: " + ImageFileName(AorB));
            return null;
        }
        String szAlias = KeyAlias(KeyCardId(cardNvm), iAgeFile);                                    // the key this file was saved with
        try {
            key = getKey(szAlias, false);                                                           // reading never creates a key
        }
        catch (VirtualCardException e) {
            key = null;
        }
        if (key == null) {                                                                          // no key: the image cannot be decrypted
            Log.d(TAG, "FileReadEncryptedBuffer: Key not found: " + szAlias);
            return null;
        }

        try {
            Cipher cipher = Cipher.getInstance(szImageCipher);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(iGcmTagSize * 8, baBuffer, iImageHeaderSize, iGcmIvSize));
            cipher.updateAAD(szAlias.getBytes(StandardCharsets.UTF_8));                             // the file must belong to this card, at this age
            int iOffset = iImageHeaderSize + iGcmIvSize;
            baBuffer = cipher.doFinal(baBuffer, iOffset, baBuffer.length - iOffset);                // decrypted image; a bad tag throws
        }
        catch (GeneralSecurityException | ProviderException e) {
            Log.d(TAG, "FileReadEncryptedBuffer: Decrypt failed: " + ImageFileName(AorB) + ": " + e.getMessage());
            return null;
        }

        aiAge[0] = iAgeFile;
        return ByteBuffer.wrap(baBuffer);
    }

    // FileAge: the age in image file A's or B's header, without decrypting it. 0 if none.
    private static int FileAge(Nvm cardNvm, short AorB) {
        byte[] baFile = cardNvm.Read(ImageFileName(AorB));
        if ((baFile == null) || (baFile.length < iImageHeaderSize)) { return 0; }
        return Math.max(0, ByteBuffer.wrap(baFile, 0, iImageHeaderSize).getInt());
    }

    // ===============================================
    // FileWriteEncryptedBuffer:
    //      encrypt the buffer under a new key and save
    //      it as image A, at age iAge.
    //
    //      AES-GCM with a key made for this save alone,
    //      alias <card id>.VCardImage.<iAge>. The alias
    //      is the AAD, binding the file to its card and
    //      age. The age goes in plain at the start of
    //      the file, so a load can find the key.
    //      File = age(4) : IV(12) : ciphertext : tag(16)
    //
    //      The new image is written to a temporary file
    //      and synced to storage, then A is renamed to
    //      B and the temporary file to A. Each rename
    //      replaces its target in one atomic step, so
    //      a crash leaves A, or no A and the last
    //      image as B: never a half-written A or B.
    //      fRotateA false (A missing or unreadable when
    //      the card was loaded): A is replaced and B,
    //      the last good image, is kept.
    //      Last, every key of the card's that neither
    //      A nor B names is deleted: the old B's, and
    //      any left by a save that failed part way.
    //      Only then is an old image beyond recovery.
    // ===============================================
    private static void FileWriteEncryptedBuffer(Nvm cardNvm, ByteBuffer buffer, int iAge, boolean fRotateA) throws VirtualCardException {
        SecretKey   key;

        String szCardId = KeyCardId(cardNvm);
        String szAlias  = KeyAlias(szCardId, iAge);
        KeyDelete(szAlias);                                                                         // left by a save that failed? Never reuse it
        key = getKey(szAlias, true);                                                                // a new key, for this save alone

        byte[] baBlob = buffer.array();                                                             // construction is complete
        byte[] baFile;
        try {
            Cipher cipher = Cipher.getInstance(szImageCipher);
            cipher.init(Cipher.ENCRYPT_MODE, key);                                                  // the Keystore chooses the IV
            cipher.updateAAD(szAlias.getBytes(StandardCharsets.UTF_8));
            byte[] baIv     = cipher.getIV();
            byte[] baCipher = cipher.doFinal(baBlob);                                               // ciphertext : tag
            baFile = ByteBuffer.allocate(iImageHeaderSize + baIv.length + baCipher.length)
                               .putInt(iAge)                                                        // age : IV : ciphertext : tag
                               .put(baIv)
                               .put(baCipher)
                               .array();
        }
        catch (GeneralSecurityException | ProviderException e) {
            Log.d(TAG, "FileWriteEncryptedBuffer: Encrypt failed: " + e.getMessage());
            throw new VirtualCardException("VCard: image encryption failed");
        }
        finally {
            Scrub(baBlob);                                                                          // don't leave the plain image to the GC
        }
        cardNvm.Write(szFileNameTmp, baFile);                                                       // the new image, synced to storage
        if (fRotateA && cardNvm.Exists(szFileNameA)) {
            cardNvm.Rename(szFileNameA, szFileNameB);                                               // the latest becomes the one before
        }
        cardNvm.Rename(szFileNameTmp, szFileNameA);                                                 // the new image is the latest
        ImageKeysPrune(szCardId, FileAge(cardNvm, Shadow.A), FileAge(cardNvm, Shadow.B));           // only A's and B's keys survive
    }

    protected static final byte SerializeOverhead = (byte)5;                                     // sentinel (1) + length (4) per serialised array
    protected static final byte ByteSentinel      = (byte)0xA5;

    protected static void SerializeByteArray(ByteBuffer b, byte[] baBlob) {
        b.put(ByteSentinel);
        b.putInt(baBlob.length);
        b.put(baBlob);
    }

    protected static byte[] DeserializeByteArray(ByteBuffer b) throws VirtualCardException {
        if (b.get() != ByteSentinel) {
            throw new VirtualCardException("Corrupt Image File");
        }
        int len = b.getInt();
        byte[] baBlob = new byte[len];
        b.get(baBlob);
        return baBlob;
    }

    protected static boolean ArraysAreEqual(byte[] baA, byte[] baB) {
        if (baA.length != baB.length) {
            return false;
        }
        for (int i = 0; i < baA.length; i++) {
            if (baA[i] != baB[i]) {
                return false;
            }
        }
        return true;
    }

   protected static boolean BytesMatch(byte[] baA, int iOffsetA, byte[] baB, int iOffsetB, int iLen) {
        if (baA.length < iOffsetA + iLen) {               return false; }
        if (baB.length < iOffsetB + iLen) {               return false; }
        for (int i = 0; i < iLen; i++) {
            if (baA[iOffsetA + i] != baB[iOffsetB + i]) { return false; }
        }
        return true;
    }

    protected static short getShort(byte[] ba, int iOffset) {                                       // big-endian: ba[iOffset] is the high byte
        return (short)(((ba[iOffset] & 0xFF) << 8) | (ba[iOffset + 1] & 0xFF));
    }

    protected static short makeShort(byte bH, byte bL) {                                            //
        return (short)(((bH & 0xFF) << 8) | (bL & 0xFF));
    }


    protected static void Scrub(byte[] ba) {                                                        // overwrite a buffer, null safe
        if (ba != null) { Arrays.fill(ba, (byte)0); }
    }

    protected static SecretKey Destroy(SecretKey key) {                                             // destroy a key if the provider allows it
        if (key != null) {                                                                          //      SecretKeySpec & DESede keys usually refuse,
            try { key.destroy(); }                                                                  //      so the best we can do then is drop the reference.
            catch (DestroyFailedException e) { /* not supported by this key type */ }
        }
        return null;
    }

    protected SecretKey ConstructDesKey(byte[] baKeyMaterial) {
        byte[] baFullSizeKey;

        switch (baKeyMaterial.length) {
            case 24:    baFullSizeKey = baKeyMaterial;
                break;
            case 16:    baFullSizeKey = new byte[24];
                arraycopy(baKeyMaterial, 0, baFullSizeKey, 0, 16);
                arraycopy(baKeyMaterial, 0, baFullSizeKey, 16, 8);
                break;
            case 8:     baFullSizeKey = new byte[24];
                arraycopy(baKeyMaterial, 0, baFullSizeKey, 0, 8);
                arraycopy(baKeyMaterial, 0, baFullSizeKey, 8, 8);
                arraycopy(baKeyMaterial, 0, baFullSizeKey, 16, 8);
                break;
            default:    return null;
        }

        try {
            DESedeKeySpec keySpec = new DESedeKeySpec(baFullSizeKey);
            SecretKeyFactory mySecretKeyFactory = SecretKeyFactory.getInstance("DESede");
            return mySecretKeyFactory.generateSecret(keySpec);
        }
        catch (Exception e) {
            Log.e(TAG, "MakeKey: " + e.getMessage());
            return null;
        }
        finally {
            if (baFullSizeKey != baKeyMaterial) {                                                   // scrub our padded copy; the caller owns baKeyMaterial
                Scrub(baFullSizeKey);
            }
        }
    }

    // =============================================================================================
    // TLV support
    //              limitations:   Tags are 1 byte
    //                         :   Lengths  are 1..255
    //                         :   Sorry! but it's simple!

    protected byte[] TlvBuild(byte bTag, byte[] baV) {                                              // *** TlvBuild
        byte[] baTlv;                                                                               //      make a primitive T.L.V.
        if (baV.length <= 127) { baTlv = new byte[2 + baV.length]; }                                //      ? length > 127 needs '1':: len
        else                   { baTlv = new byte[2 + 1 + baV.length]; }                            //        length < 128 is just a simple length
        int iOffset = 0;                                                                            //        Note: Max length catered for here is 255!
        baTlv[iOffset++] = bTag;                                                                    //      insert T
        if (baV.length > 127) { baTlv[iOffset++] = (byte)0x81; }                                    //      insert L
        baTlv[iOffset++] = (byte)baV.length;                                                        //
        arraycopy(baV, 0, baTlv, iOffset, baV.length);                                       //      insert V
        return baTlv;                                                                               // return. job done.
    }

    protected byte[] TlvBuild(byte bTag, ArrayList<byte[]> tagList) {                               // *** TlvBuild
        return TlvBuild(bTag, TlvList(tagList));                                                    //
    }                                                                                               //

    protected byte[] TlvList(ArrayList<byte[]> tagList) {                                           // *** TlvList
        int iLen = 0;                                                                               //      TLV element list into byte[]
        for (byte[] baTt : tagList) { iLen += baTt.length; }                                        //      calculate space to return all
        byte[] baA5contents = new byte[iLen];                                                       //      create that much  space
        int iOffset = 0;                                                                            //
        for (byte[] baTt : tagList) {                                                               //      copy each tlv into this space
            arraycopy(baTt, 0, baA5contents, iOffset, baTt.length);                          //
            iOffset += baTt.length;                                                                 //
        }                                                                                           //
        return baA5contents;                                                                        // return with a job done well!
    }                                                                                               //


    protected byte[] WrapAsFci(byte[] baAid, byte[] baTlvA5) {                                      // build 6F <len> opt<aid> <a5>

        boolean f6F_Long;
        if (baAid != null) {  f6F_Long = ( (2 + baAid.length + baTlvA5.length) > 127); }            // assumes AID len < 127.
        else               {  f6F_Long = (                     baTlvA5.length  > 127); }            // no AID here

        byte[] baFci = new byte[((f6F_Long) ? 3:2) +                                                // size of the whole
                                ((baAid != null) ? (2 + baAid.length) : 0 ) +                       //
                                baTlvA5.length];                                                    //

        int iOffset=0;                                                                              // Start filling it...
        baFci[iOffset++] = 0x6F;                                                                    // 6F : FCI tag
        if (f6F_Long) { baFci[iOffset++] = (byte)0x81; }                                            //    optional extended len
        baFci[iOffset++] = (byte)(baFci.length-iOffset);                                            //    len
        if (baAid != null) {                                                                        //    optional AID
            baFci[iOffset++] = (byte) 0x84;                                                         //        84 : tag
            baFci[iOffset++] = (byte) baAid.length;                                                 //           len
            arraycopy(baAid, 0, baFci, iOffset, baAid.length);                                      //           body
            iOffset += baAid.length;                                                                //
        }
        arraycopy(baTlvA5, 0, baFci, iOffset, baTlvA5.length);                                      //         A5: T, L, & V
        return baFci;
    }


// =================================================================================================
// Helper functions used by the subclasses and VCard users.
//

    protected static String bytesToHex(byte[] bytes) {
        if (bytes == null) { return "<null>"; }
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

}
