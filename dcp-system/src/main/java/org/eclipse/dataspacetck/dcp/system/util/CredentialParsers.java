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
import org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.eclipse.dataspacetck.dcp.system.generation.Vc20JosePresentationGenerator.ENVELOPED_VC_TYPE;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.TYPE;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.VC;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.VERIFIABLE_CREDENTIAL_CLAIM;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.VP;

/**
 * Extracts credentials and presentations from JWTs, supporting both VC Data Model 1.1 ({@code vc}/{@code vp} claims)
 * and VC Data Model 2.0 secured with JOSE (the claims set is the credential/presentation itself).
 */
public final class CredentialParsers {
    private static final Set<String> REGISTERED_JWT_CLAIMS = Set.of("iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf");

    private CredentialParsers() {
    }

    /**
     * Detects the format of a credential from its JWT claims.
     */
    public static CredentialFormat detectCredentialFormat(JWTClaimsSet claims) {
        return claims.getClaim(VC) != null ? CredentialFormat.VC1_0_JWT : CredentialFormat.VC2_0_JOSE;
    }

    /**
     * Returns the credential contained in the JWT claims: the {@code vc} claim for VC 1.1, otherwise the claims set
     * without the registered JWT claims.
     */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> credentialClaims(JWTClaimsSet claims) {
        var vc = claims.getClaim(VC);
        if (vc instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        return withoutRegisteredClaims(claims);
    }

    /**
     * Returns the presentations contained in the JWT claims: the {@code vp} claim (a single object or a list) for
     * VC 1.1, otherwise the claims set without the registered JWT claims.
     */
    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> presentations(JWTClaimsSet claims) {
        var vp = claims.getClaim(VP);
        if (vp == null) {
            return List.of(withoutRegisteredClaims(claims));
        }
        if (vp instanceof Map<?, ?> map) {
            return List.of((Map<String, Object>) map);
        }
        if (vp instanceof Collection<?> collection) {
            return List.copyOf((Collection<Map<String, Object>>) collection);
        }
        throw new IllegalArgumentException("Unsupported 'vp' claim type: " + vp.getClass().getName());
    }

    /**
     * Returns the raw credential JWTs of a presentation. Plain strings (VC 1.1) are returned as they are,
     * {@code EnvelopedVerifiableCredential} objects (VC 2.0) are unwrapped from their {@code data:} URL.
     */
    public static List<String> credentialJwts(Map<String, Object> presentation) {
        var credentials = presentation.get(VERIFIABLE_CREDENTIAL_CLAIM);
        if (credentials == null) {
            return List.of();
        }
        var list = credentials instanceof Collection<?> c ? c : List.of(credentials);
        return list.stream().map(CredentialParsers::unwrapCredential).toList();
    }

    private static String unwrapCredential(Object credential) {
        if (credential instanceof String jwt) {
            return jwt;
        }
        if (credential instanceof Map<?, ?> map) {
            var type = map.get(TYPE);
            var isEnveloped = ENVELOPED_VC_TYPE.equals(type) || (type instanceof Collection<?> types && types.contains(ENVELOPED_VC_TYPE));
            if (isEnveloped && map.get("id") instanceof String id && id.startsWith("data:")) {
                var separator = id.indexOf(',');
                if (separator > 0) {
                    return id.substring(separator + 1);
                }
            }
        }
        throw new IllegalArgumentException("Unsupported credential entry in presentation: " + credential);
    }

    private static Map<String, Object> withoutRegisteredClaims(JWTClaimsSet claims) {
        var map = new LinkedHashMap<>(claims.getClaims());
        map.keySet().removeAll(REGISTERED_JWT_CLAIMS);
        return map;
    }
}
