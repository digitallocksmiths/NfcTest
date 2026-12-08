Echo off
SET PRIVATE=HostPrivate.key
SET PUBLIC=HostCert.Cer

Echo Are you sure you want to do this?
Echo The public key generated her needs to be built into the application.
Echo All card images generated with the previous key will be invalid.
Echo Use ^C to terminate this batch, now before it is to late
Echo Or Press another key to generate a whole load of additional work!

Pause:
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out %PRIVATE%
openssl req -x509 -new -key %PRIVATE% -sha256 -days 3650 -subj "/CN=VCard Management Key/O=Digital Locksmiths Ltd." -out %PUBLIC%


Echo Now you need to copy the %PUBLIC% file to the Android project directory "app/HostCert/"
Pause: