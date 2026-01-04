# Generate a new Certificate Authority and an intermediate CA

This documentation explains how to create :
    - a new Certificate Authority
    - an intermediate CA (RFC 5280)
    - an CRL Signing Certificate
    - an OCSP Signing Certificate

You must do this on a secure computer, offline if possible, and erase the private keys once they are saved securely.

# root CA

## Generate the private key

Generate an RSA private key of 4096 bits :

    openssl genrsa -out root_ca.key 4096

## Generate the certificate

Generate the certificate with a *20 years* validity. The `YOUR_CA_NAME` must be replaced with the name of your 
Certificate Authority.

Create the file `root_ext.cnf` with the following content (while adapting the URL(s)) :

    [ v3_ca ]
    basicConstraints = critical, CA:true, pathlen:1
    keyUsage = critical, keyCertSign, cRLSign

    subjectKeyIdentifier = hash
    authorityKeyIdentifier = keyid:always
    
    crlDistributionPoints = URI:http://pki.example.com/root.crl
    authorityInfoAccess = caIssuers;URI:http://pki.example.com/root_ca.pem

Generate the certificate with a *20 years* validity. The `YOUR_CA_NAME` must be replaced with the name of your 
Certificate Authority :

    openssl req -x509 -new -key root_ca.key -sha256 -days 7300 -out root_ca.pem -subj "/C=BE/ST=Belgium/O=YOUR_ORG_NAME/CN=YOUR_CA_NAME" -config root_ext.cnf -extensions v3_ca

# Intermediate CA

## Generate the private key

Generate an RSA private key of 4096 bits :

    openssl genrsa -out intermediate_ca.key 4096

## Generate and signing the certificate 

The `YOUR_INTERMEDIATE_CA_NAME` must be replaced with the name of your Intermediate Certificate Authority then execute :

    openssl req -new -key intermediate_ca.key -out intermediate_ca.csr -subj "/C=BE/ST=Belgium/O=YOUR_ORG_NAME/CN=YOUR_INTERMEDIATE_CA_NAME"

Create the file `intermediate_ext.cnf` with the following content (while adapting the URL(s)) :

    [ v3_ca ]
    basicConstraints = critical, CA:true, pathlen:0
    keyUsage = critical, keyCertSign, cRLSign

    subjectKeyIdentifier = hash
    authorityKeyIdentifier = keyid:always
    
    crlDistributionPoints = URI:http://pki.example.com/intermediate.crl
    authorityInfoAccess = @aia_section
    
    [aia_section]
    caIssuers;URI.1 = http://pki.example.com/root_ca.pem

To sign, execute :

    openssl x509 -req -in intermediate_ca.csr -CA root_ca.pem -CAkey root_ca.key -CAcreateserial -out intermediate_ca.pem -days 1825 -sha256 -extfile intermediate_ext.cnf -extensions v3_ca

and then verify :

    openssl verify -CAfile root_ca.pem intermediate_ca.pem

# Deliverable

## Chain bundle 

    cat intermediate_ca.pem root_ca.pem > ca_chain.pem

## Export root CA for Windows (.p12)

    openssl pkcs12 -export -nokeys -in root_ca.pem -out root_ca.p12 -passout pass:

# CRL Signing Certificate

This is a special limited CA to only be able to sign the CRL. This allows to automatize the CRL signing without
risking compromise the CA intermediate private key.

## Generate the private key

Generate an RSA private key of 4096 bits :

    openssl genrsa -out crl_signer.key 4096

## Generate and signing the certificate 

The `O=YOUR_CA_NAME` must be replaced with the name of your Intermediate Certificate Authority.

    openssl req -new -key crl_signer.key -out crl_signer.csr -subj "/C=BE/ST=Belgium/O=YOUR_ORG_NAME/CN=Intermediate CRL Signer"

Create the file `crl_signer_ext.cnf` with the following content (while adapting the URL(s)) :

    [ v3_req ]
    basicConstraints = critical, CA:true
    keyUsage = critical, cRLSign

    subjectKeyIdentifier = hash
    authorityKeyIdentifier = keyid:always
    
and then execute :

    openssl x509 -req -in crl_signer.csr -CA intermediate_ca.pem -CAkey intermediate_ca.key -CAcreateserial -out crl_signer.pem -days 1825 -sha256 -extfile crl_signer_ext.cnf -extensions v3_req

and then verify :

    openssl verify -CAfile ca_chain.pem crl_signer.pem

# OCSP Certificate

## Generate the private key

Generate an RSA private key of 4096 bits :

    openssl genrsa -out ocsp_key.key 4096

## Generate and signing the certificate 

The `O=YOUR_CA_NAME` must be replaced with the name of your Intermediate Certificate Authority.

    openssl req -new -key ocsp_key.key -out ocsp_cert.csr -subj "/C=BE/ST=Belgium/O=YOUR_ORG_NAME/CN=OCSP Signer"

Create the file `ocsp_signer_ext.cnf` with the following content (while adapting the URL(s)) :

    [ v3_req ]
    basicConstraints = critical, CA:false
    keyUsage = critical, digitalSignature
    extendedKeyUsage = critical, OCSPSigning
    
and then execute :

    openssl x509 -req -in ocsp_cert.csr -CA intermediate_ca.pem -CAkey intermediate_ca.key -CAcreateserial -out ocsp_cert.pem -days 1825 -sha256 -extfile ocsp_signer_ext.cnf -extensions v3_req

and then verify :

    openssl verify -CAfile ca_chain.pem ocsp_cert.pem

