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

import com.nimbusds.jwt.JWTClaimsSet;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import org.eclipse.dataspacetck.core.api.system.CallbackEndpoint;
import org.eclipse.dataspacetck.core.spi.system.ServiceConfiguration;
import org.eclipse.dataspacetck.core.spi.system.ServiceResolver;
import org.eclipse.dataspacetck.dcp.system.cs.CredentialApiHandler;
import org.eclipse.dataspacetck.dcp.system.cs.CredentialObject;
import org.eclipse.dataspacetck.dcp.system.cs.CredentialOfferHandler;
import org.eclipse.dataspacetck.dcp.system.cs.CredentialService;
import org.eclipse.dataspacetck.dcp.system.cs.CredentialServiceImpl;
import org.eclipse.dataspacetck.dcp.system.cs.PresentationHandler;
import org.eclipse.dataspacetck.dcp.system.cs.SecureTokenServerImpl;
import org.eclipse.dataspacetck.dcp.system.did.DidClient;
import org.eclipse.dataspacetck.dcp.system.did.DidDocumentHandler;
import org.eclipse.dataspacetck.dcp.system.generation.CredentialGenerator;
import org.eclipse.dataspacetck.dcp.system.generation.Generators;
import org.eclipse.dataspacetck.dcp.system.handler.SchemaProvider;
import org.eclipse.dataspacetck.dcp.system.issuer.CredentialRequestHandler;
import org.eclipse.dataspacetck.dcp.system.issuer.IssuerMetadataHandler;
import org.eclipse.dataspacetck.dcp.system.issuer.IssuerService;
import org.eclipse.dataspacetck.dcp.system.issuer.IssuerServiceImpl;
import org.eclipse.dataspacetck.dcp.system.message.DcpMessageBuilder;
import org.eclipse.dataspacetck.dcp.system.model.vc.CredentialConstants;
import org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat;
import org.eclipse.dataspacetck.dcp.system.model.vc.VcContainer;
import org.eclipse.dataspacetck.dcp.system.model.vc.VerifiableCredential;
import org.eclipse.dataspacetck.dcp.system.profile.ScopeConfiguration;
import org.eclipse.dataspacetck.dcp.system.revocation.BitstringStatusListService;
import org.eclipse.dataspacetck.dcp.system.revocation.CredentialRevocationHandler;
import org.eclipse.dataspacetck.dcp.system.revocation.CredentialRevocationService;
import org.eclipse.dataspacetck.dcp.system.revocation.StatusList2021Service;
import org.eclipse.dataspacetck.dcp.system.sts.SecureTokenServer;
import org.eclipse.dataspacetck.dcp.system.sts.StsClient;
import org.eclipse.dataspacetck.dcp.system.verifier.BaseTokenValidationService;
import org.eclipse.dataspacetck.dcp.system.verifier.VerifierTriggerHandler;
import org.jetbrains.annotations.NotNull;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;

import static java.time.Instant.now;
import static java.util.Objects.requireNonNull;
import static java.util.UUID.randomUUID;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.CREDENTIAL_MESSAGE_TYPE;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.CREDENTIAL_SERVICE_TYPE;
import static org.eclipse.dataspacetck.dcp.system.profile.TestProfile.MEMBERSHIP_CREDENTIAL_TYPE;
import static org.eclipse.dataspacetck.dcp.system.profile.TestProfile.SENSITIVE_DATA_CREDENTIAL_TYPE;

/**
 * Assembles services that must reinitialized per test invocation.
 */
public class ServiceAssembly {
    private final CredentialService credentialService;
    private final SecureTokenServer secureTokenServer;
    private final IssuerService issuerService;
    private final CredentialRevocationService revocationService;
    private final ScopeConfiguration scopeConfiguration;

    public ServiceAssembly(BaseAssembly baseAssembly, ServiceResolver resolver, ServiceConfiguration configuration) {
        var tokenService = baseAssembly.getHolderTokenService();
        // present credentials of every supported format, so that credentials written by the system under test can be
        // presented regardless of the configured profile
        var generators = Arrays.stream(CredentialFormat.values())
                .map(format -> Generators.presentationGenerator(format, baseAssembly.getHolderDid(), baseAssembly.getHolderKeyService()))
                .toList();
        var mapper = baseAssembly.getMapper();

        var supportedCredentials = buildSupportedCredentials();
        scopeConfiguration = ScopeConfiguration.from(configuration);
        var scopePattern = scopeConfiguration.getPattern();
        secureTokenServer = new SecureTokenServerImpl(configuration, scopePattern);
        var csMapper = JsonMapper.builder().disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();
        credentialService = new CredentialServiceImpl(baseAssembly.getHolderDid(), generators, secureTokenServer,
                baseAssembly.getHolderTokenService(), csMapper, scopePattern, baseAssembly.getCredentialFormat());
        issuerService = new IssuerServiceImpl(baseAssembly.getIssuerKeyService(), baseAssembly.getIssuerTokenService(), supportedCredentials);
        revocationService = createRevocationService(baseAssembly);

        var endpoint = (CallbackEndpoint) requireNonNull(resolver.resolve(CallbackEndpoint.class, configuration));
        var monitor = configuration.getMonitor();

        // register the handlers

        // ... for presentation query
        var presentationHandler = new PresentationHandler(credentialService, tokenService, mapper, monitor);
        endpoint.registerProtocolHandler("/presentations/query", presentationHandler);

        // ... for credential issuance
        endpoint.registerProtocolHandler("/credentials", new CredentialApiHandler(credentialService, mapper, issuerService));
        endpoint.registerProtocolHandler("/offers", new CredentialOfferHandler(credentialService));
        endpoint.registerProtocolHandler("/requests/.*", new CredentialRequestHandler(issuerService, mapper));
        endpoint.registerProtocolHandler("/metadata", new IssuerMetadataHandler(supportedCredentials, mapper, baseAssembly.getIssuerDid()));

        endpoint.registerHandler("/holder/did.json", new DidDocumentHandler(baseAssembly.getHolderDidService(), mapper));
        endpoint.registerHandler("/verifier/did.json", new DidDocumentHandler(baseAssembly.getVerifierDidService(), mapper));
        endpoint.registerHandler("/issuer/did.json", new DidDocumentHandler(baseAssembly.getIssuerDidService(), mapper));
        endpoint.registerHandler("/thirdparty/did.json", new DidDocumentHandler(baseAssembly.getThirdPartyDidService(), mapper));
        endpoint.registerHandler("/nocapability/did.json", new DidDocumentHandler(baseAssembly.getNoCapabilityDidService(), mapper));
        endpoint.registerHandler("/multivm/did.json", new DidDocumentHandler(baseAssembly.getMultiVmDidService(), mapper));

        // ... for the verifier's trigger endpoint
        endpoint.registerProtocolHandler("/api/trigger", new VerifierTriggerHandler(baseAssembly.getVerifierTokenService(),
                mapper,
                baseAssembly.getVerifierKeyService(),
                baseAssembly.getVerifierDid(),
                new BaseTokenValidationService(),
                revocationService,
                scopeConfiguration.getScope(MEMBERSHIP_CREDENTIAL_TYPE)));

        // ... for revocation
        endpoint.registerHandler("/statuslist/.*", new CredentialRevocationHandler(revocationService, mapper));
        // ... schema validation
        endpoint.registerProtocolHandler("/schema/.*", new SchemaProvider());
    }

    public CredentialService getCredentialService() {
        return credentialService;
    }

    public IssuerService getIssuerService() {
        return issuerService;
    }

    public CredentialRevocationService getRevocationService() {
        return revocationService;
    }

    public StsClient getStsClient() {
        return secureTokenServer;
    }

    public ScopeConfiguration getScopeConfiguration() {
        return scopeConfiguration;
    }

    /**
     * Loads the test credentials into the system under test.
     *
     * @param correlation the holder PID the credentials are delivered under. Passed in rather than read from the
     *                    {@link BaseAssembly} so that a test overriding its holder PID seeds credentials under the
     *                    same id it later sends messages with.
     */
    public void issueCredentials(BaseAssembly baseAssembly, String correlation) {
        var issuerDid = baseAssembly.getIssuerDid();
        var credentialGenerator = Generators.credentialGenerator(baseAssembly.getCredentialFormat(), issuerDid, baseAssembly.getIssuerKeyService());

        var holderDid = baseAssembly.getHolderDid();

        var membershipContainer = createVcContainer(issuerDid, holderDid, credentialGenerator, MEMBERSHIP_CREDENTIAL_TYPE);
        var sensitiveDataContainer = createVcContainer(issuerDid, holderDid, credentialGenerator, SENSITIVE_DATA_CREDENTIAL_TYPE);

        var claimSet = new JWTClaimsSet.Builder()
                .issuer(issuerDid)
                .audience(holderDid)
                .subject(issuerDid)
                .jwtID(randomUUID().toString())
                .issueTime(new Date())
                .expirationTime(Date.from(now().plusSeconds(600)))
                .build();

        var token = baseAssembly.getIssuerKeyService().sign(Collections.emptyMap(), claimSet);

        sendCredentialMessage(baseAssembly, correlation, token, membershipContainer, sensitiveDataContainer);
    }

    @NotNull
    public VcContainer createVcContainer(String issuerDid, String holderDid,
                                         CredentialGenerator credentialGenerator,
                                         String credentialType) {
        return createVcContainer(issuerDid, holderDid, credentialGenerator, credentialType, Map.of("id", holderDid, "foo", "bar"));
    }

    @NotNull
    public VcContainer createVcContainer(String issuerDid, String holderDid,
                                         CredentialGenerator credentialGenerator,
                                         String credentialType,
                                         Map<String, Object> subjectProperties) {
        return createVcContainer(issuerDid, holderDid, credentialGenerator, List.of(), credentialType, subjectProperties);
    }

    @NotNull
    public VcContainer createVcContainer(String issuerDid, String holderDid,
                                         CredentialGenerator credentialGenerator,
                                         List<String> additionalContext,
                                         String credentialType,
                                         Map<String, Object> subjectProperties) {
        var credential = createCredential(credentialGenerator.getFormat(), issuerDid, holderDid, additionalContext, credentialType, subjectProperties);
        var result = credentialGenerator.generateCredential(credential);
        return new VcContainer(credentialType, result.getContent(), credential, credentialGenerator.getFormat());
    }

    private Map<String, CredentialObject> buildSupportedCredentials() {
        var map = new HashMap<String, CredentialObject>();

        Arrays.stream(CredentialFormat.values()).map(format -> format.profileString).forEach(profile -> {
            var membershipCredential = CredentialObject.Builder.newInstance()
                    .id(UUID.randomUUID().toString())
                    .type("CredentialObject")
                    .credentialType(MEMBERSHIP_CREDENTIAL_TYPE)
                    .offerReason("issuance")
                    .bindingMethods(Collections.singletonList("did:web"))
                    .profile(profile)
                    .build();
            map.put(membershipCredential.getId(), membershipCredential);

            var sensitiveDataCredential = CredentialObject.Builder.newInstance()
                    .id(UUID.randomUUID().toString())
                    .type("CredentialObject")
                    .credentialType(SENSITIVE_DATA_CREDENTIAL_TYPE)
                    .offerReason("issuance")
                    .bindingMethods(Collections.singletonList("did:web"))
                    .profile(profile)
                    .build();
            map.put(sensitiveDataCredential.getId(), sensitiveDataCredential);
        });

        return Collections.unmodifiableMap(map);
    }

    private CredentialRevocationService createRevocationService(BaseAssembly baseAssembly) {
        return switch (baseAssembly.getRevocationListType().toLowerCase()) {
            case "bitstringstatuslist" ->
                    new BitstringStatusListService(baseAssembly.getIssuerDid(), baseAssembly.getAddress());
            case "statuslist2021" -> new StatusList2021Service(baseAssembly.getIssuerDid(), baseAssembly.getAddress());
            default ->
                    throw new IllegalArgumentException("Unsupported revocation list type: " + baseAssembly.getRevocationListType());
        };
    }

    protected void sendCredentialMessage(BaseAssembly baseAssembly, String correlation, String token, VcContainer... credentials) {


        var credentialsPayload = Stream.of(credentials).map(vc -> Map.of(
                "credentialType", vc.credentialType(),
                "format", vc.format().profileString,
                "payload", vc.rawCredential()
        )).toList();

        var credentialsObject = DcpMessageBuilder.newInstance()
                .type(CREDENTIAL_MESSAGE_TYPE)
                .property("issuerPid", UUID.randomUUID().toString())
                .property("holderPid", correlation)
                .property("credentials", credentialsPayload)
                .property("status", "ISSUED");

        var msg = baseAssembly.getMapper().writeValueAsString(credentialsObject.build());
        sendCredentialServiceMessage(msg, "/credentials", token, baseAssembly.getHolderDid());
    }

    /**
     * Sends a message to the credential service.
     *
     * @param messageObject the message object to send, e.g. a CredentialMessage, a CredentialOfferMessage, etc.
     * @param path          the exact endpoint path to send the message to
     * @param token         the ID token to use for authentication
     * @param holderDid     the holder DID. Used to resolve the message recipient's CredentialService base URL.
     */
    private void sendCredentialServiceMessage(String messageObject, String path, String token, String holderDid) {
        var dd = new DidClient(false).resolveDocument(holderDid);
        var service = dd.getServiceEntry(CREDENTIAL_SERVICE_TYPE);

        try {
            var rq = new Request.Builder()
                    .url(service.serviceEndpoint() + path)
                    .post(RequestBody.create(messageObject, MediaType.parse("application/json")))
                    .addHeader("Authorization", "Bearer " + token)
                    .build();

            var client = new OkHttpClient();
            try (var response = client.newCall(rq).execute()) {
                if (!response.isSuccessful()) {
                    throw new RuntimeException("Failed to seed credentials: " + response.message());
                }
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private VerifiableCredential createCredential(CredentialFormat format, String issuerDid, String holderDid, List<String> additionalContext, String credentialType, Map<String, Object> subjectProperties) {
        var baseContext = format == CredentialFormat.VC2_0_JOSE ? CredentialConstants.CONTEXT_V2 : CredentialConstants.CONTEXT_V1;
        var context = Stream.concat(Stream.of(baseContext), additionalContext.stream()).distinct().toList();
        var validFrom = Instant.now().toString();
        var validUntil = Instant.now().plusSeconds(600).toString();
        var builder = VerifiableCredential.Builder.newInstance();
        if (format == CredentialFormat.VC2_0_JOSE) {
            builder.validFrom(validFrom).validUntil(validUntil);
        } else {
            builder.issuanceDate(validFrom).expirationDate(validUntil);
        }
        return builder
                .id("urn:uuid:" + randomUUID())
                .issuer(issuerDid)
                .type(Stream.of("VerifiableCredential", credentialType).distinct().toList())
                .context(context)
                // credential subject cannot be empty
                .credentialSubject(Optional.ofNullable(subjectProperties).orElse(Map.of("id", holderDid, "foo", "bar")))
                .build();

    }

}
