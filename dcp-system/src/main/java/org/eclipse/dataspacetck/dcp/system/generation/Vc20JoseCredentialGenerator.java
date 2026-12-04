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
import org.eclipse.dataspacetck.dcp.system.model.vc.VerifiableCredential;
import org.eclipse.dataspacetck.dcp.system.service.Result;

import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import static java.lang.String.format;
import static java.time.Instant.now;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialConstants.CONTEXT_V1;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialConstants.CONTEXT_V2;
import static org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat.VC2_0_JOSE;

/**
 * Generates a verifiable credential conforming to the VC Data Model 2.0, secured with JOSE as defined by
 * <a href="https://www.w3.org/TR/vc-jose-cose/">VC-JOSE-COSE</a>: the JWT claims set is the credential itself.
 * <p>
 * The credential model is normalized to VC Data Model 2.0: the v1 base context is replaced by the v2 one and
 * {@code issuanceDate}/{@code expirationDate} are mapped to {@code validFrom}/{@code validUntil}, so callers can build
 * credentials independently of the profile in use.
 */
public class Vc20JoseCredentialGenerator implements CredentialGenerator {
    public static final String VC_JWT_TYPE = "vc+jwt";

    private final String issuerDid;
    private final KeyService keyService;

    public Vc20JoseCredentialGenerator(String issuerDid, KeyService keyService) {
        this.issuerDid = issuerDid;
        this.keyService = keyService;
    }

    /**
     * Converts the credential into its VC Data Model 2.0 JSON representation.
     */
    public static Map<String, Object> toVc20Map(VerifiableCredential credential) {
        var map = new LinkedHashMap<>(credential.toMap());

        var context = new ArrayList<>(credential.getContext());
        context.remove(CONTEXT_V1);
        context.remove(CONTEXT_V2);
        context.add(0, CONTEXT_V2);
        map.put("@context", context);

        var validFrom = credential.getValidFrom() != null ? credential.getValidFrom() : credential.getIssuanceDate();
        var validUntil = credential.getValidUntil() != null ? credential.getValidUntil() : credential.getExpirationDate();
        map.remove("issuanceDate");
        map.remove("expirationDate");
        map.remove("validFrom");
        map.remove("validUntil");
        if (validFrom != null) {
            map.put("validFrom", validFrom);
        }
        if (validUntil != null) {
            map.put("validUntil", validUntil);
        }
        map.values().removeIf(Objects::isNull);
        return map;
    }

    @Override
    public CredentialFormat getFormat() {
        return VC2_0_JOSE;
    }

    @Override
    public Result<String> generateCredential(VerifiableCredential credential) {
        if (!issuerDid.equals(credential.getIssuer())) {
            throw new RuntimeException(format("Credential issuer '%s' not equal to issuer DID: %s", credential.getIssuer(), issuerDid));
        }
        var credentialSubjectId = (String) credential.getCredentialSubject().get("id");
        if (credentialSubjectId == null) {
            throw new RuntimeException("credentialSubject must contain an 'id' property");
        }
        var now = new Date();
        var builder = new JWTClaimsSet.Builder();
        toVc20Map(credential).forEach(builder::claim);
        var claims = builder
                .issuer(issuerDid)
                .subject(credentialSubjectId)
                .jwtID(credential.getId())
                .notBeforeTime(now)
                .issueTime(now)
                .expirationTime(Date.from(now().plusSeconds(300)))
                .build();
        var keyId = issuerDid + "#" + keyService.getPublicKey().getKeyID();
        return Result.success(keyService.sign(Map.of("kid", keyId, "typ", VC_JWT_TYPE), claims));
    }
}
