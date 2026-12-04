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

import com.nimbusds.jwt.JWTClaimsSet;
import org.eclipse.dataspacetck.dcp.system.crypto.KeyService;
import org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat;
import org.eclipse.dataspacetck.dcp.system.model.vc.VcContainer;
import org.eclipse.dataspacetck.dcp.system.service.Result;

import java.util.Date;
import java.util.List;
import java.util.Map;

import static java.util.UUID.randomUUID;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.VERIFIABLE_CREDENTIAL_CLAIM;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialConstants.CONTEXT_V2;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat.VC2_0_JOSE;

/**
 * Generates a verifiable presentation conforming to the VC Data Model 2.0, secured with JOSE as defined by
 * <a href="https://www.w3.org/TR/vc-jose-cose/">VC-JOSE-COSE</a>: the JWT claims set is the presentation itself and
 * every credential is embedded as an {@code EnvelopedVerifiableCredential}.
 */
public class Vc20JosePresentationGenerator implements PresentationGenerator {
    public static final String VP_JWT_TYPE = "vp+jwt";
    public static final String ENVELOPED_VC_TYPE = "EnvelopedVerifiableCredential";
    public static final String VC_JWT_DATA_URL_PREFIX = "data:application/vc+jwt,";

    private final String holderDid;
    private final KeyService keyService;

    public Vc20JosePresentationGenerator(String holderDid, KeyService keyService) {
        this.holderDid = holderDid;
        this.keyService = keyService;
    }

    @Override
    public PresentationFormat getFormat() {
        return PresentationFormat.JWT;
    }

    @Override
    public CredentialFormat getCredentialFormat() {
        return VC2_0_JOSE;
    }

    @Override
    public Result<String> generatePresentation(String audience, String holderDid, List<VcContainer> credentials) {
        var now = new Date();
        var envelopedCredentials = credentials.stream()
                .map(container -> Map.of(
                        "@context", List.of(CONTEXT_V2),
                        "id", VC_JWT_DATA_URL_PREFIX + container.rawCredential(),
                        "type", ENVELOPED_VC_TYPE))
                .toList();
        var claims = new JWTClaimsSet.Builder()
                .claim("@context", List.of(CONTEXT_V2))
                .claim("type", List.of("VerifiablePresentation"))
                .claim("holder", holderDid)
                .claim(VERIFIABLE_CREDENTIAL_CLAIM, envelopedCredentials)
                .issuer(this.holderDid)
                .audience(audience)
                .subject(holderDid)
                .jwtID(randomUUID().toString())
                .notBeforeTime(now)
                .issueTime(now)
                .expirationTime(Date.from(now.toInstant().plusSeconds(300)))
                .build();
        var keyId = this.holderDid + "#" + keyService.getPublicKey().getKeyID();
        return Result.success(keyService.sign(Map.of("kid", keyId, "typ", VP_JWT_TYPE), claims));
    }
}
