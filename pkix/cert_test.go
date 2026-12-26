/*-
 * Copyright 2015 Square Inc.
 * Copyright 2014 CoreOS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package pkix

import (
	"bytes"
	"testing"
	"time"
)

const (
	// hostname used by CA certificate
	authHostname = "CA"

	// ca.key is rsaPrivKeyAuthPEM from key_test.go
	// ./certstrap init --c "USA" -o "etcd-ca" --ou "CA" --cn "CA" --key ca.key --expires "100 years"
	certAuthPEM = `-----BEGIN CERTIFICATE-----
MIIFNjCCAx6gAwIBAgIBATANBgkqhkiG9w0BAQsFADA6MQwwCgYDVQQGEwNVU0Ex
EDAOBgNVBAoTB2V0Y2QtY2ExCzAJBgNVBAsTAkNBMQswCQYDVQQDEwJDQTAgFw0y
NjEyMjYxOTI0MjFaGA8yMTI2MTIyNjE5MzQyMVowOjEMMAoGA1UEBhMDVVNBMRAw
DgYDVQQKEwdldGNkLWNhMQswCQYDVQQLEwJDQTELMAkGA1UEAxMCQ0EwggIiMA0G
CSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDTI2YF2I/WYjqqlSEizuI3iQZUg4bf
pwV7PneWyMM1SfUv+epw6VE1FpymAmSEG8xv9IRW/Sa4sLRv5scksZOEgolDKLX8
JwYuJcUsqO7LHxVKwoK5E6GngtkswulSFx+1cH40xRSQk4JA97K28W+lh44PuspU
rctd/Y+1mkhhCsGSYBx3CSqhWFO68+rDlqk51REL72tv260lq5oSQSFWsfWutb04
FQ1t7Re7mKwzMQeiFJ954Coh1HU8+sxGZzx4R8RtYpd/wnPCuLQXs+Gt/G3HP15P
fIBOk2vxvkbVdkhz2wpQbur7wFXiuAukCN3+ff7u9oXskbJ3uiGKne0jN1/83uPB
b7wbslBZEMnB/nYQaYzeaITIEx5/8H2WmuNI75sdHKMQCNZTsb4y7Lb2YqLuXeH7
ddF0GV6vaYt+xqpiMWZJWRfdR/gQ1Rq7bq/eOJUkHMsEdquDgVNwAFfdL3pSJCK9
znTOnXBKRMRydmNiwZyqBkqcsMrpfhOHAAZ8+WQlsru4SHh8u2T2ZV+MM+7h+Cnl
vnYywJ1en8UZuc6kMYAQZOCxOrooo8JEjFTltMffy/+PYwjcxI3J+xvvc+cyeqoC
k1DcyuTBvtSZ1Ur11p2UOfpfjsYoqaDsyop4nhfGjyPfYtYJ2kZPT2bJauHTqGyu
oAcTxmbW+auw6wIDAQABo0UwQzAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgw
BgEB/wIBADAdBgNVHQ4EFgQUgxM5OZlNggo5iiPZjXvGbJUqLQUwDQYJKoZIhvcN
AQELBQADggIBAJD0ZYHIzE13PDWKw0knNJFzvjyL70G+p0jwwAFBMb4X4/BUW071
7azOfwR6EGu280qMtUOOg/mOKihtfsbpSRBeGMwefB+Ar9oSrdJTXVqNVE26HbcO
ohRkybbky1x1PknzxRau1NQR5e1dYNQH+YOfTZZmwWNKShLmg3vtOfrc+PU05uhB
AFMNWo0RKsu1TCATN0eaUWo2qoUWHG3XnclodyWCvoi9/hsdCxuUPUzlvyc5+Pe1
WMMD8a9+YHdIdiV5ae6G1J07TQHN0HGs6+EjPeQWua04lPbNjWwkbWBwb6cjikSU
7PY3aNq0unenGpZMkYPuPTHO9f6EN8Y5siSbU2E033DGxWJnsnjKYVBCRhU3+rbP
oJhhYBwCuKul9ivr8Y4sJ9LJhviBpQphuvWMqyJAlEyJwwqciBDSjie9xRGDqgkR
Lj+8+zjX8bgQxtrS0tJliORT0Sn80qxQGeLA3XHoAqg8ydEl4aOIDwIXXP9vnJRW
z+THcI+P7fl+QqGO6vC8liwopQ9YX6CinjZWrxfEN7kGMVo8Kl3RjxG3Wt3kLJ1W
p1C1BXk7U6dgab3jder85JicmdCzkJhyZrQHOVpISxG0f6fHHEgMdku0ToN4mT8b
QtwZtCGWZt92T+31jKP6K7nFkcXb3eQ9v4DkHdmtl8XIPPSIwz6xSw0f
-----END CERTIFICATE-----
`
	badCertAuthPEM = `-----BEGIN CERTIFICATE-----
MIIB9zCCAWKgAwIBAgIBATALBgkqhkiG9w0BAQUwMTEMMAoGA1UEBhMDVVNBMRQw
EgYAVQQKEwtDb3JlT1MgSW5jLjELMAkGA1UEAxMCQ0EwHhcNMTQwMzA5MjE1NDI5
WhcNMjQwMzA5MjI1NDI5WjAxMQwwCgYDVQQGEwNVU0ExFDASBgNVBAoTC0NvcmVP
UyBJbmMuMQswCQYDVQQDEwJDQTCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA
xLZYiSaYRWC90r/W+3cVFI6NnWfEo9Wrbn/PsJRz+Nn1NURuLpYWrMSZa1ihipVr
bPY9Xi8Xo5YCll2z9RcWoVp0ASU1VxctXKWbsk/lqnAKDX+/lTW4iKERUF67NOlR
GFtBzq7iVPQT7qNYCMu3CRG/4cTuOcCglH/xE9HdgdcCAwEAAaMjMCEwDgYDVR0P
AQH/BAQDAgAEMA8GA1UdEwEB/wQFMAMBAf8wCwYJKoZIhvcNAQEFA4GBAL129Vc3
lcfYfSfI2fMgkG3hc2Yhtu/SJ7wRFqlrNBM9lnNJnYMF+fAWv6u8xix8OWfYs38U
BB6sTriDpe5oo2H0o7Pf5ACE3IIy2Cf2+HAmNClYrdlwNYfP7aUazbEhuzPcvJYA
zPNy61oRnsETV77BH+JQ7j4E+pAJ5MHpKUcq
-----END CERTIFICATE-----
`
	wrongCertAuthPEM = `-----BEGIN WRONG CERTIFICATE-----
MIIB9zCCAWKgAwIBAgIBATALBgkqhkiG9w0BAQUwMTEMMAoGA1UEBhMDVVNBMRQw
EgYDVQQKEwtDb3JlT1MgSW5jLjELMAkGA1UEAxMCQ0EwHhcNMTQwMzA5MTgzMzQx
WhcNMjQwMzA5MTkzMzQxWjAxMQwwCgYDVQQGEwNVU0ExFDASBgNVBAoTC0NvcmVP
UyBJbmMuMQswCQYDVQQDEwJDQTCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA
ptSfk77PDDWYiNholqgPyQwtnf7hmoFGEqiA4Cu0u+LW7vLqkysaXHUVjQH/ditJ
FPlvwsllgPbgCF9bUzrCbXbrV2xjIhairyOGFSrLGBZMIB91xHXPlFhy2U+4Piio
bisrv2InHvPTyyZqVbqLDhF8DmVMIZI/UCOKtCMSrN8CAwEAAaMjMCEwDgYDVR0P
AQH/BAQDAgAEMA8GA1UdEwEB/wQFMAMBAf8wCwYJKoZIhvcNAQEFA4GBAHKzf9iH
fKUdWUz5Ue8a1yRRTu5EuGK3pz22x6udcIYH6KFBPVfj5lSbbE3NirE7TKWvF2on
SCP/620bWJMxqNAYdwpiyGibsiUlueWB/3aavoq10MIHA6MBxw/wrsoLPns9f7dP
+ddM40NjuI1tvX6SnUwuahONdvUJDxqVR+AM
-----END WRONG CERTIFICATE-----
`
	// ./certstrap request-cert --c "USA" -o "etcd-ca" --ou "host1" --cn "host1"
	// ./certstrap sign host1 --CA CA --expires "100 years"
	certHostPEM = `-----BEGIN CERTIFICATE-----
MIIEdzCCAl+gAwIBAgIQMMa/mwxROyskR0SDpkERKTANBgkqhkiG9w0BAQsFADA6
MQwwCgYDVQQGEwNVU0ExEDAOBgNVBAoTB2V0Y2QtY2ExCzAJBgNVBAsTAkNBMQsw
CQYDVQQDEwJDQTAgFw0yNjEyMjYxOTI0MjFaGA8yMTI2MTIyNjE5MzQyMFowQDEM
MAoGA1UEBhMDVVNBMRAwDgYDVQQKEwdldGNkLWNhMQ4wDAYDVQQLEwVob3N0MTEO
MAwGA1UEAxMFaG9zdDEwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDM
vJtagCQLnG3nYFwKv9XOYSNe5F0lRPc5FXEDY0UVmCfdZctvD1ixulTehgSvBuWy
5xosMmAl2V8GDjLmFJVx+Nxj24FqzfR8vZAtjFnIga5x8LohoGIRQAkO3AHDMUji
pTbGIC8rhKtHg3rPL1awzc0/OcyDDa7iYk/wWGN1QottVe0I99JWio+ESpu0N+tC
QUaV78Qzb0EcGxaGLgZHNhQ8sVkNshLUyDIobmnCBE9j1abPKbGNWPQXFMPYt/aT
T97TXZoZ4hCPkDi3KIAovBK3fM6vGCVIEf4MtNPJP2Hh5wI6Vnje069wZtUYvIZp
4jacKVRL+kJXNPZXQGsBAgMBAAGjcTBvMA4GA1UdDwEB/wQEAwIDuDAdBgNVHSUE
FjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwHQYDVR0OBBYEFCw7+mctoOisWXmqhl93
CtAqV0tFMB8GA1UdIwQYMBaAFIMTOTmZTYIKOYoj2Y17xmyVKi0FMA0GCSqGSIb3
DQEBCwUAA4ICAQCGvplPWqzKw0Fv9+uUMuWtFe7j6bqDKmFO69XHeMeADhSLbSb7
CKGFl50iFk9TyFUA73GVqze7rcvJ+/2vFki1ffLhyVBjE0D1ifb4oTt+EjuL9CV+
ZjdwAV2PCNltBw08AjNhKSW5LkaFUqt5prWWLhzr5RfztTGLVICGmccDQnsND4qN
rXVphmzaU2O2HBAWRyw9Foc4lqAyeVO/RF/0/DimIPbVAnQb0H6NmJe1E5kugS5S
yo616Ny9DfwbOGg60nB997cQWIUULH7N33RiB/s490VcvhOkZhl+crrxajjFQBxY
yJswy6OvQo8WRRKWbqNcMMSCo6EOkwV5ZtnYxR88ry4Kjcub+h0gve1wALk2wv7B
/wAzh9b3ARDj+Aq2Y4rBmK9EijacDLP8ANGnMzi2FddqxCyBsfaGCeRJUn/3dpPZ
tjD3FRhNxsgNRRHX2NO8KXqB3MKcWnvk4+p7SBHM1aCW3rhINtyDBJ9FCFYV4IMw
bMzdbH8q7uJWum6sA5cDUrPlE+Shnt0MpIXQrfOK7xyxb7pdyCrLficVFxc7HItW
7wACSj+9WsN19CqjVa/a+MjaOcK8s+Yujrbk2XnQ3ySfVnTLH0KPAhRuRj+UGBdR
wPHXUNAgjXzsE7jYBp+hd2WyQDrlOQvERjg1YYDeQBjyCc1+5O4RYI9Ovw==
-----END CERTIFICATE-----
`
)

func TestCertificateAuthority(t *testing.T) {
	crt, err := NewCertificateFromPEM([]byte(certAuthPEM))
	if err != nil {
		t.Fatal("Failed to parse certificate from PEM:", err)
	}

	if err = crt.CheckAuthority(); err != nil {
		t.Fatal("Failed to check self-sign:", err)
	}

	if err = crt.VerifyHost(crt, authHostname); err != nil {
		t.Fatal("Failed to verify CA:", err)
	}

	duration := crt.GetExpirationDuration()
	expireDate, _ := time.Parse("2006-Jan-02", "2024-Feb-03")
	if !time.Now().Add(duration).After(expireDate) {
		t.Fatal("Failed to get correct expiration")
	}

	pemBytes, err := crt.Export()
	if err != nil {
		t.Fatal("Failed exporting PEM-format bytes:", err)
	}
	if !bytes.Equal(pemBytes, []byte(certAuthPEM)) {
		t.Fatal("Failed exporting the same PEM-format bytes")
	}
}

func TestWrongCertificate(t *testing.T) {
	if _, err := NewCertificateFromPEM([]byte("-")); err == nil {
		t.Fatal("Expect not to parse certificate from PEM:", err)
	}

	if _, err := NewCertificateFromPEM([]byte(wrongCertAuthPEM)); err == nil {
		t.Fatal("Expect not to parse certificate from PEM:", err)
	}
}

func TestBadCertificate(t *testing.T) {
	crt, err := NewCertificateFromPEM([]byte(badCertAuthPEM))
	if err != nil {
		t.Fatal("Failed to parse certificate from PEM:", err)
	}

	if _, err = crt.GetRawCertificate(); err == nil {
		t.Fatal("Expect not to get x509.Certificate")
	}

	if err = crt.CheckAuthority(); err == nil {
		t.Fatal("Expect not to get x509.Certificate")
	}

	if err = crt.VerifyHost(crt, authHostname); err == nil {
		t.Fatal("Expect not to get x509.Certificate")
	}

	if duration := crt.GetExpirationDuration(); duration.Hours() >= 0 {
		t.Fatal("Expect not to get positive duration")
	}

	pemBytes, err := crt.Export()
	if err != nil {
		t.Fatal("Failed exporting PEM-format bytes:", err)
	}
	if !bytes.Equal(pemBytes, []byte(badCertAuthPEM)) {
		t.Fatal("Failed exporting the same PEM-format bytes")
	}
}

func TestCertificateVerify(t *testing.T) {
	crtAuth, err := NewCertificateFromPEM([]byte(certAuthPEM))
	if err != nil {
		t.Fatal("Failed to parse certificate from PEM:", err)
	}

	crtHost, err := NewCertificateFromPEM([]byte(certHostPEM))
	if err != nil {
		t.Fatal("Failed to parse certificate from PEM:", err)
	}

	if err = crtAuth.VerifyHost(crtHost, csrHostname); err != nil {
		t.Fatal("Verify certificate host from CA:", err)
	}
}
