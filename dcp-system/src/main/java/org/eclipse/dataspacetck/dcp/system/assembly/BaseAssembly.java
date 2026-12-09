/*
 *  Copyright (c) 2025 Metaform Systems, Inc.
 *
 *  This program and the accompanying materials are made available under the
 *  terms of the Apache License, Version 2.0 which is available at
 *  https://www.apache.org/licenses/LICENSE-2.0
 *
 *  SPDX-License-Identifier: Apache-2.0
 *
 *  Contributors:
 *       Metaform Systems, Inc. - initial API and implementation
 *
 */

package org.eclipse.dataspacetck.dcp.system.assembly;

import org.eclipse.dataspacetck.core.spi.system.SystemConfiguration;
import org.eclipse.dataspacetck.dcp.system.crypto.KeyService;
import org.eclipse.dataspacetck.dcp.system.crypto.KeyServiceImpl;
import org.eclipse.dataspacetck.dcp.system.crypto.Keys;
import org.eclipse.dataspacetck.dcp.system.cs.TokenValidationService;
import org.eclipse.dataspacetck.dcp.system.cs.TokenValidationServiceImpl;
import org.eclipse.dataspacetck.dcp.system.did.DidService;
import org.eclipse.dataspacetck.dcp.system.did.DidServiceImpl;
import org.eclipse.dataspacetck.dcp.system.did.IssuerDidService;
import org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import static java.lang.String.format;
import static java.util.Optional.ofNullable;
import static java.util.UUID.randomUUID;
import static org.eclipse.dataspacetck.core.api.system.SystemsConstants.TCK_CALLBACK_ADDRESS;
import static org.eclipse.dataspacetck.core.api.system.SystemsConstants.TCK_DEFAULT_CALLBACK_ADDRESS;
import static org.eclipse.dataspacetck.core.api.system.SystemsConstants.TCK_PREFIX;

/**
 * Assembles immutable services that are used across test invocations.
 */
public class BaseAssembly {
    public static final String CREDENTIAL_PROFILE_PROPERTY = TCK_PREFIX + ".credential.profile";
    /**
     * Overrides the revocation list type derived from {@link #CREDENTIAL_PROFILE_PROPERTY}.
     *
     * @deprecated configure {@link #CREDENTIAL_PROFILE_PROPERTY} instead.
     */
    @Deprecated
    public static final String REVOCATION_TYPE_PROPERTY = TCK_PREFIX + ".revocation.type";

    private final String address;
    private final String issuerDid;
    private final KeyService issuerKeyService;
    private final DidService issuerDidService;
    private final String holderDid;
    private final KeyService holderKeyService;
    private final DidService holderDidService;
    private final String verifierDid;
    private final KeyService verifierKeyService;
    private final DidService verifierDidService;
    private final TokenValidationService verifierTokenService;
    private final TokenValidationService holderTokenService;
    private final TokenValidationService issuerTokenService;
    private final String thirdPartyDid;
    private final KeyServiceImpl thirdPartyKeyService;
    private final DidServiceImpl thirdPartyDidService;
    private final String noCapabilityDid;
    private final KeyServiceImpl noCapabilityKeyService;
    private final DidServiceImpl noCapabilityDidService;
    private final String multiVmDid;
    private final KeyServiceImpl multiVmKeyService;
    private final KeyServiceImpl multiVmSecondaryKeyService;
    private final DidServiceImpl multiVmDidService;
    private final ObjectMapper mapper;
    private final String holderPid;
    private final String verifierTriggerEndpoint;
    private final String revocationListType;
    private final CredentialFormat credentialFormat;

    public BaseAssembly(SystemConfiguration configuration) {
        mapper = new ObjectMapper();
        address = configuration.getPropertyAsString(TCK_CALLBACK_ADDRESS, TCK_DEFAULT_CALLBACK_ADDRESS);
        var verifierDid = configuration.getPropertyAsString(TCK_PREFIX + ".did.verifier", null);
        this.verifierDid = Objects.requireNonNullElseGet(verifierDid, () -> parseDid("verifier"));
        var id = configuration.getPropertyAsString(TCK_PREFIX + ".did.issuer", null);
        issuerDid = Objects.requireNonNullElseGet(id, () -> parseDid("issuer"));
        var issuerKey = Optional.ofNullable(configuration.getPropertyAsString(TCK_PREFIX + ".key.issuer", null))
                .map(Keys::parseEcKey)
                .orElseGet(Keys::generateEcKey);

        var did3p = configuration.getPropertyAsString(TCK_PREFIX + ".did.thirdparty", null);
        this.thirdPartyDid = Objects.requireNonNullElseGet(did3p, () -> parseDid("thirdparty"));
        issuerKeyService = new KeyServiceImpl(issuerKey);
        issuerDidService = new IssuerDidService(issuerDid, address, issuerKeyService);
        issuerTokenService = new TokenValidationServiceImpl(issuerDid);

        var hd = configuration.getPropertyAsString(TCK_PREFIX + ".did.holder", null);
        var key = Optional.ofNullable(configuration.getPropertyAsString(TCK_PREFIX + ".key.holder", null))
                .map(Keys::parseEcKey)
                .orElseGet(Keys::generateEcKey);
        holderDid = Objects.requireNonNullElseGet(hd, () -> parseDid("holder"));
        holderKeyService = new KeyServiceImpl(key);
        holderDidService = new DidServiceImpl(holderDid, address, holderKeyService);
        holderTokenService = new TokenValidationServiceImpl(holderDid);

        holderPid = ofNullable(configuration.getPropertyAsString(TCK_PREFIX + ".credentials.correlation.id", null)).orElseGet(() -> randomUUID().toString());

        verifierTokenService = new TokenValidationServiceImpl(this.verifierDid);
        verifierKeyService = new KeyServiceImpl(Keys.generateEcKey());
        verifierDidService = new DidServiceImpl(this.verifierDid, address, verifierKeyService);
        verifierTriggerEndpoint = Objects.requireNonNullElse(configuration.getPropertyAsString(TCK_PREFIX + ".vpp.trigger.endpoint", null), address + "/api/trigger");

        thirdPartyKeyService = new KeyServiceImpl(Keys.generateEcKey());
        thirdPartyDidService = new DidServiceImpl(thirdPartyDid, address, thirdPartyKeyService);

        var did4nc = configuration.getPropertyAsString(TCK_PREFIX + ".did.nocapability", null);
        noCapabilityDid = Objects.requireNonNullElseGet(did4nc, () -> parseDid("nocapability"));
        noCapabilityKeyService = new KeyServiceImpl(Keys.generateEcKey());
        noCapabilityDidService = new DidServiceImpl(noCapabilityDid, address, List.of(noCapabilityKeyService), false);

        var did4mv = configuration.getPropertyAsString(TCK_PREFIX + ".did.multivm", null);
        multiVmDid = Objects.requireNonNullElseGet(did4mv, () -> parseDid("multivm"));
        multiVmKeyService = new KeyServiceImpl(Keys.generateEcKey());
        multiVmSecondaryKeyService = new KeyServiceImpl(Keys.generateEcKey());
        multiVmDidService = new DidServiceImpl(multiVmDid, address, List.of(multiVmKeyService, multiVmSecondaryKeyService), true);

        var profile = configuration.getPropertyAsString(CREDENTIAL_PROFILE_PROPERTY, CredentialFormat.VC2_0_JOSE.profileString);
        credentialFormat = CredentialFormat.fromProfile(profile)
                .orElseThrow(() -> new IllegalArgumentException(format("Unsupported value for '%s': '%s'. Supported values are: %s",
                        CREDENTIAL_PROFILE_PROPERTY, profile, Arrays.stream(CredentialFormat.values()).map(f -> f.profileString).toList())));
        // the revocation list type follows from the credential profile, unless explicitly overridden (deprecated)
        revocationListType = configuration.getPropertyAsString(REVOCATION_TYPE_PROPERTY, credentialFormat.revocationListType);
    }

    public String getVerifierTriggerEndpoint() {
        return verifierTriggerEndpoint;
    }

    public TokenValidationService getIssuerTokenService() {
        return issuerTokenService;
    }

    public ObjectMapper getMapper() {
        return mapper;
    }

    public String getAddress() {
        return address;
    }

    public String getVerifierDid() {
        return verifierDid;
    }

    public TokenValidationService getVerifierTokenService() {
        return verifierTokenService;
    }

    public KeyService getVerifierKeyService() {
        return verifierKeyService;
    }

    public DidService getVerifierDidService() {
        return verifierDidService;
    }

    public String getHolderDid() {
        return holderDid;
    }

    public KeyService getHolderKeyService() {
        return holderKeyService;
    }

    public DidService getHolderDidService() {
        return holderDidService;
    }

    public TokenValidationService getHolderTokenService() {
        return holderTokenService;
    }

    public String getIssuerDid() {
        return issuerDid;
    }

    public KeyService getIssuerKeyService() {
        return issuerKeyService;
    }

    public DidService getIssuerDidService() {
        return issuerDidService;
    }

    public String getThirdPartyDid() {
        return thirdPartyDid;
    }

    public KeyServiceImpl getThirdPartyKeyService() {
        return thirdPartyKeyService;
    }

    public DidServiceImpl getThirdPartyDidService() {
        return thirdPartyDidService;
    }

    public String getHolderPid() {
        return holderPid;
    }

    public String getRevocationListType() {
        return revocationListType;
    }

    /**
     * Returns the format in which the TCK issues and presents credentials, as configured by
     * {@link #CREDENTIAL_PROFILE_PROPERTY}.
     */
    public CredentialFormat getCredentialFormat() {
        return credentialFormat;
    }

    public String getNoCapabilityDid() {
        return noCapabilityDid;
    }

    public KeyServiceImpl getNoCapabilityKeyService() {
        return noCapabilityKeyService;
    }

    public DidServiceImpl getNoCapabilityDidService() {
        return noCapabilityDidService;
    }

    public String getMultiVmDid() {
        return multiVmDid;
    }

    public KeyServiceImpl getMultiVmKeyService() {
        return multiVmKeyService;
    }

    public DidServiceImpl getMultiVmDidService() {
        return multiVmDidService;
    }

    private String parseDid(String discriminator) {
        var uri = URI.create(address);
        return uri.getPort() != 443 ? format("did:web:%s%%3A%s:%s", uri.getHost(), uri.getPort(), discriminator)
                : format("did:web:%s:%s", uri.getHost(), discriminator);
    }

}
