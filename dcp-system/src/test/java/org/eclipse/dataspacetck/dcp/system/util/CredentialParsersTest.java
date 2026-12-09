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


package org.eclipse.dataspacetck.dcp.system.util;

import com.nimbusds.jwt.JWTClaimsSet;
import org.junit.jupiter.api.Test;

import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat.VC1_0_JWT;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat.VC2_0_JOSE;

class CredentialParsersTest {

    @Test
    void credentialClaims_vc11() {
        var vc = Map.<String, Object>of("id", "urn:uuid:1", "type", List.of("VerifiableCredential"));
        var claims = new JWTClaimsSet.Builder().issuer("did:web:issuer").claim("vc", vc).build();

        assertThat(CredentialParsers.detectCredentialFormat(claims)).isEqualTo(VC1_0_JWT);
        assertThat(CredentialParsers.credentialClaims(claims)).isEqualTo(vc);
    }

    @Test
    void credentialClaims_vc20_stripsRegisteredClaims() {
        var claims = new JWTClaimsSet.Builder()
                .issuer("did:web:issuer")
                .subject("did:web:holder")
                .jwtID("urn:uuid:1")
                .issueTime(new Date())
                .expirationTime(new Date())
                .claim("id", "urn:uuid:1")
                .claim("issuer", "did:web:issuer")
                .claim("validFrom", "2026-01-01T00:00:00Z")
                .build();

        assertThat(CredentialParsers.detectCredentialFormat(claims)).isEqualTo(VC2_0_JOSE);
        assertThat(CredentialParsers.credentialClaims(claims))
                .containsOnlyKeys("id", "issuer", "validFrom");
    }

    @Test
    void presentations_vc11_singleObject() {
        var vp = Map.<String, Object>of("verifiableCredential", List.of("jwt1", "jwt2"));
        var claims = new JWTClaimsSet.Builder().claim("vp", vp).build();

        var presentations = CredentialParsers.presentations(claims);

        assertThat(presentations).hasSize(1);
        assertThat(CredentialParsers.credentialJwts(presentations.get(0))).containsExactly("jwt1", "jwt2");
    }

    @Test
    void presentations_vc11_list() {
        var claims = new JWTClaimsSet.Builder()
                .claim("vp", List.of(Map.of("verifiableCredential", List.of("jwt1")), Map.of("verifiableCredential", List.of("jwt2"))))
                .build();

        assertThat(CredentialParsers.presentations(claims)).hasSize(2);
    }

    @Test
    void presentations_vc20_unwrapsEnvelopedCredentials() {
        var claims = new JWTClaimsSet.Builder()
                .issuer("did:web:holder")
                .claim("type", List.of("VerifiablePresentation"))
                .claim("verifiableCredential", List.of(
                        Map.of("id", "data:application/vc+jwt,jwt1", "type", "EnvelopedVerifiableCredential"),
                        Map.of("id", "data:application/vc+jwt,jwt2", "type", List.of("EnvelopedVerifiableCredential"))))
                .build();

        var presentations = CredentialParsers.presentations(claims);

        assertThat(presentations).singleElement().satisfies(vp -> assertThat(vp).doesNotContainKey("iss"));
        assertThat(CredentialParsers.credentialJwts(presentations.get(0))).containsExactly("jwt1", "jwt2");
    }

    @Test
    void credentialJwts_noCredentials() {
        assertThat(CredentialParsers.credentialJwts(Map.of())).isEmpty();
    }

    @Test
    void credentialJwts_unsupportedEntry() {
        var vp = Map.<String, Object>of("verifiableCredential", List.of(Map.of("id", "urn:uuid:1", "type", "VerifiableCredential")));

        assertThatThrownBy(() -> CredentialParsers.credentialJwts(vp)).isInstanceOf(IllegalArgumentException.class);
    }
}
