SET APPPUBLIC=..\..\AppCert.Cer
SET HOSTPUBLIC=..\..\HostKeys\HostCert.Cer
SET HOSTPRIVATE=..\..\HostKeys\HostPrivate.key


SET DESTINATION=Output
SET TEMPFILE=signed.der

rem SET KEYMODE=rsa_oaep_md:sha256 
SET KEYMFG=rsa_mgf1_md:sha1


SET FORMAT=DER

SET IMAGE=1000000000000001_1
openssl cms -sign -binary -nodetach -in %IMAGE%.json -signer %HOSTPUBLIC% -inkey %HOSTPRIVATE% -outform DER -out %TEMPFILE%
openssl cms -encrypt -binary -in %TEMPFILE% -outform %FORMAT% -aes-256-cbc -recip %APPPUBLIC% -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 -keyopt %KEYMFG% -out %DESTINATION%\%IMAGE%.json.p7m



del %TEMPFILE%

















 