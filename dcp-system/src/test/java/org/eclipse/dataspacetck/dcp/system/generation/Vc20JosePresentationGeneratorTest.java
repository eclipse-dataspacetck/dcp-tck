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
import org.eclipse.dataspacetck.dcp.system.model.vc.VcContainer;
import org.eclipse.dataspacetck.dcp.system.model.vc.VerifiableCredential;
import org.eclipse.dataspacetck.dcp.system.util.CredentialParsers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.text.ParseException;
import java.util.List;
import java.util.Map;

import static java.time.Instant.now;
import static java.util.UUID.randomUUID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;
import static org.eclipse.dataspacetck.dcp.system.crypto.Keys.createVerifier;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialConstants.CONTEXT_V2;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat.VC2_0_JOSE;

class Vc20JosePresentationGeneratorTest {
    private static final String ISSUER_DID = "did:web:localhost%3A8083:issuer";
    private static final String HOLDER_DID = "did:web:localhost%3A8083:holder";
    private static final String VERIFIER_DID = "did:web:localhost%3A8083:verifier";

    private Vc20JosePresentationGenerator generator;
    private KeyServiceImpl holderKeyService;
    private Vc20JoseCredentialGenerator credentialGenerator;

    @BeforeEach
    void setUp() {
        holderKeyService = new KeyServiceImpl(Keys.generateEcKey());
        generator = new Vc20JosePresentationGenerator(HOLDER_DID, holderKeyService);
        credentialGenerator = new Vc20JoseCredentialGenerator(ISSUER_DID, new KeyServiceImpl(Keys.generateEcKey()));
    }

    @Test
    void verifyGeneration() throws ParseException, JOSEException {
        var credential = VerifiableCredential.Builder.newInstance()
                .id("urn:uuid:" + randomUUID())
                .issuer(ISSUER_DID)
                .validFrom(now().toString())
                .type(List.of("VerifiableCredential", "MembershipCredential"))
                .credentialSubject(Map.of("id", HOLDER_DID))
                .build();
        var rawCredential = credentialGenerator.generateCredential(credential).getContent();
        var container = new VcContainer("MembershipCredential", rawCredential, credential, VC2_0_JOSE);

        var jwt = generator.generatePresentation(VERIFIER_DID, HOLDER_DID, List.of(container));
        var parsed = SignedJWT.parse(jwt.getContent());
        var claims = parsed.getJWTClaimsSet();

        assertThat(generator.getCredentialFormat()).isEqualTo(VC2_0_JOSE);
        assertThat(parsed.getHeader().getType().getType()).isEqualTo("vp+jwt");
        assertThat(parsed.getHeader().getKeyID()).isEqualTo(HOLDER_DID + "#" + holderKeyService.getPublicKey().getKeyID());
        assertThat(claims.getClaim("vp")).isNull();
        assertThat(claims.getStringListClaim("@context")).containsExactly(CONTEXT_V2);
        assertThat(claims.getStringListClaim("type")).containsExactly("VerifiablePresentation");
        assertThat(claims.getStringClaim("holder")).isEqualTo(HOLDER_DID);
        assertThat(claims.getIssuer()).isEqualTo(HOLDER_DID);
        assertThat(claims.getSubject()).isEqualTo(HOLDER_DID);
        assertThat(claims.getAudience()).containsExactly(VERIFIER_DID);

        assertThat(claims.getListClaim("verifiableCredential")).singleElement().satisfies(entry -> {
            assertThat(entry).asInstanceOf(MAP)
                    .containsEntry("type", "EnvelopedVerifiableCredential")
                    .containsEntry("id", "data:application/vc+jwt," + rawCredential);
        });

        // the credential can be unwrapped again
        var presentations = CredentialParsers.presentations(claims);
        assertThat(presentations).hasSize(1);
        assertThat(CredentialParsers.credentialJwts(presentations.get(0))).containsExactly(rawCredential);

        var verifier = createVerifier(holderKeyService.getPublicKey().toECKey().toECPublicKey());
        assertThat(parsed.verify(verifier)).isTrue();
    }
}
