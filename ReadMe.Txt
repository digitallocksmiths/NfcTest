Testers will also need to know:                                                                                                                                                     
  - They must allow installing from unknown sources, or install with adb install -r app-release.apk.                                                                                  
  - Their phone needs NFC/HCE and Android 7.0 (API 24) or later.                                                                                                                      
  - Installing a later build over this one keeps their cards. Uninstalling deletes their cards and the keys that protect them.     


After installing the application.
1: Copy the image files to   <your phone>\Android\data\com.digitallocksmiths.sodor\files.
2: use the "IMPORT" button to load an image. Ideally one Card1 image and another Card2 image.
3: The "CARD" button lets you set the default/active card image.
4: Call me if/when it does not work. I've tested on Android10/Huawei and Android17/Pixel8Pro.
5: Export generates a full Json image of the active card. This is a debug feature. The app will not support exporting its keys in future.


Remember: If you load an image it destroys the current active image for that card.
          If you export and image it overwrites the export file
          