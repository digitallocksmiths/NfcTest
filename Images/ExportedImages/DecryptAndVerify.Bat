SET APPPUBLIC=..\AppCert.Cer
SET HOSTPUBLIC=..\HostKeys\HostCert.Cer
SET HOSTPRIVATE=..\HostKeys\HostPrivate.key

SET DESTINATION=Decrypted
SET TEMPFILE=signed.der


SET FORMAT=DER

SET IMAGE=1000000000000001_1
openssl cms -decrypt -binary -inform DER -in %IMAGE%.json.p7m -recip %HOSTPUBLIC% -inkey %HOSTPRIVATE% -out %TEMPFILE%
openssl cms -verify  -binary -inform DER -in %TEMPFILE% -CAfile %APPPUBLIC% -out %DESTINATION%\%IMAGE%.json


del %TEMPFILE%
























 