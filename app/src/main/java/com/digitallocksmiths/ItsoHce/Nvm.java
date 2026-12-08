package com.digitallocksmiths.ItsoHce;

import android.util.Base64;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;

// NvmFile.java
// save and recover byte[] from file system.
// This provides Non-Volatile storage capabilities for the emulated media.
//
// Emulating storage as file per sector ensures there is no collateral damage
// from a single failed update.
//
// ToDo:
//      This class should also encrypt and decrypt the data.
//


public class Nvm {
    String TAG = "Nvm";

    String szImageDir;
    // private Key Key;

    public Nvm(String szImageDir /* key here */) {                                              // Constructor
        this.szImageDir = szImageDir.endsWith(File.separator) ? szImageDir : szImageDir + File.separator;

        File dir = new File(szImageDir);
        if (!dir.exists()) {
            dir.mkdirs();
        }

        // this.Key = Key;
    }

    public void Write(String szFilename, byte[] baFileContents) throws VCard.VirtualCardException {  // Save to file
        Log.d(TAG, "Write: " + szFilename);

        byte[] data = (baFileContents != null) ? baFileContents : new byte[0];
        byte[] baBase64 = Base64.encode(data, Base64.NO_WRAP);

        try (FileOutputStream stream = new FileOutputStream(szImageDir + szFilename)) {          // creates or truncates
            stream.write(baBase64);
            stream.getFD().sync();                                                                  // on the flash before anyone renames it
        } catch (IOException e) {
            throw new VCard.VirtualCardException("Error writing file: " + szFilename);
        }
    }

    // Rename: replaces any existing szTo, in one atomic step (rename(2) on the same file system).
    public void Rename(String szFrom, String szTo) throws VCard.VirtualCardException {
        Log.d(TAG, "Rename: " + szFrom + " -> " + szTo);
        if (!new File(szImageDir + szFrom).renameTo(new File(szImageDir + szTo))) {
            throw new VCard.VirtualCardException("Error renaming file: " + szFrom + " to " + szTo);
        }
    }

    public boolean Exists(String szFilename) {
        return new File(szImageDir + szFilename).isFile();
    }

    public byte[] Read(String szFilename)  {                                                        // Load from file
        Log.d(TAG, "Read: " + szFilename);

        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new FileReader(szImageDir + szFilename))) {
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line);
            }
            return Base64.decode(sb.toString(), Base64.DEFAULT);
        }
        catch (Exception e) {                                                                       // if it fails we get null
            return null;
        }
    }

    public void WipeDirectory() {
        File dir = new File(szImageDir);
        for (File file : dir.listFiles()) {
            file.delete();
        }
    }


}
