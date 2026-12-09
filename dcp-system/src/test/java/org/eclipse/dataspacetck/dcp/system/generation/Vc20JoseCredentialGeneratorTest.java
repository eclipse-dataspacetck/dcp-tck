/*
 *  Copyright (c) 2026 Think-it GmbH
 *
 *  This program and the accompanying materials are made available under the
 *  terms of the Apache License, Version 2.0 which is available at
 *  https://www.apache.org/licenses/LICENSE-2.0
 *
 *  SPDX-License-Identifier: Apache-2.0
 *
 *  Contributors:
 *       Think-it GmbH - initial API and implementation
 *
 */


package org.eclipse.dataspacetck.dcp.system.generation;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jwt.SignedJWT;
import org.eclipse.dataspacetck.dcp.system.crypto.KeyServiceImpl;
import org.eclipse.dataspacetck.dcp.system.crypto.Keys;
import org.eclipse.dataspacetck.dcp.system.model.vc.VerifiableCredential;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.text.ParseException;
import java.util.List;
import java.util.Map;

import static java.time.Instant.now;
import static java.util.UUID.randomUUID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.eclipse.dataspacetck.dcp.system.crypto.Keys.createVerifier;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialConstants.CONTEXT_V1;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialConstants.CONTEXT_V2;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat.VC2_0_JOSE;

class Vc20JoseCredentialGeneratorTest {
    private static final String ISSUER_DID = "did:web:localhost%3A8083:issuer";
    private static final String SUBJECT_DID = "did:web:localhost%3A8083:subject";

    private Vc20JoseCredentialGenerator generator;
    private KeyServiceImpl keyService;

    @BeforeEach
    void setUp() {
        keyService = new KeyServiceImpl(Keys.generateEcKey());
        generator = new Vc20JoseCredentialGenerator(ISSUER_DID, keyService);
    }

    @Test
    void verifyGeneration() throws ParseException, JOSEException {
        var credentialId = "urn:uuid:" + randomUUID();
        var validFrom = now().toString();
        var validUntil = now().plusSeconds(600).toString();
        var credential = VerifiableCredential.Builder.newInstance()
                .credentialSubject(Map.of("id", SUBJECT_DID, "memberLevel", "gold"))
                .id(credentialId)
                .validFrom(validFrom)
                .validUntil(validUntil)
                .issuer(ISSUER_DID)
                .type(List.of("VerifiableCredential"))
                .context(List.of(CONTEXT_V2))
                .build();

        var jwt = generator.generateCredential(credential);
        var parsed = SignedJWT.parse(jwt.getContent());
        var claims = parsed.getJWTClaimsSet();

        assertThat(generator.getFormat()).isEqualTo(VC2_0_JOSE);
        assertThat(parsed.getHeader().getType().getType()).isEqualTo("vc+jwt");
        assertThat(parsed.getHeader().getKeyID()).isEqualTo(ISSUER_DID + "#" + keyService.getPublicKey().getKeyID());
        // the claims set is the credential itself
        assertThat(claims.getClaim("vc")).isNull();
        assertThat(claims.getStringListClaim("@context")).containsExactly(CONTEXT_V2);
        assertThat(claims.getClaim("credentialSubject")).isNotNull();
        assertThat(claims.getStringClaim("id")).isEqualTo(credentialId);
        assertThat(claims.getStringClaim("issuer")).isEqualTo(ISSUER_DID);
        assertThat(claims.getStringClaim("validFrom")).isEqualTo(validFrom);
        assertThat(claims.getStringClaim("validUntil")).isEqualTo(validUntil);
        assertThat(claims.getClaims()).doesNotContainKeys("issuanceDate", "expirationDate");
        assertThat(claims.getIssuer()).isEqualTo(ISSUER_DID);
        assertThat(claims.getSubject()).isEqualTo(SUBJECT_DID);
        assertThat(claims.getJWTID()).isEqualTo(credentialId);
        assertThat(claims.getIssueTime()).isNotNull();
        assertThat(claims.getExpirationTime()).isNotNull();

        var verifier = createVerifier(keyService.getPublicKey().toECKey().toECPublicKey());
        assertThat(parsed.verify(verifier)).isTrue();
    }

    @Test
    void verifyGeneration_normalizesVc11Model() throws ParseException {
        var issuanceDate = now().toString();
        var expirationDate = now().plusSeconds(600).toString();
        var credential = VerifiableCredential.Builder.newInstance()
                .credentialSubject(Map.of("id", SUBJECT_DID))
                .id("urn:uuid:" + randomUUID())
                .issuanceDate(issuanceDate)
                .expirationDate(expirationDate)
                .issuer(ISSUER_DID)
                .type(List.of("VerifiableCredential"))
                .context(List.of(CONTEXT_V1, "https://example.com/custom/v1"))
                .build();

        var claims = SignedJWT.parse(generator.generateCredential(credential).getContent()).getJWTClaimsSet();

        assertThat(claims.getStringListClaim("@context")).containsExactly(CONTEXT_V2, "https://example.com/custom/v1");
        assertThat(claims.getStringClaim("validFrom")).isEqualTo(issuanceDate);
        assertThat(claims.getStringClaim("validUntil")).isEqualTo(expirationDate);
        assertThat(claims.getClaims()).doesNotContainKeys("issuanceDate", "expirationDate");
    }

    @Test
    void verifyGeneration_noSubjectId_throwsException() {
        var credential = VerifiableCredential.Builder.newInstance()
                .credentialSubject(Map.of("memberLevel", "gold"))
                .id("urn:uuid:" + randomUUID())
                .validFrom(now().toString())
                .issuer(ISSUER_DID)
                .type(List.of("VerifiableCredential"))
                .build();

        assertThatThrownBy(() -> generator.generateCredential(credential))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("credentialSubject must contain an 'id' property");
    }
}
