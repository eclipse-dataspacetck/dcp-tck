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

package org.eclipse.dataspacetck.dcp.system.cs;

import com.nimbusds.jwt.SignedJWT;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import org.eclipse.dataspacetck.dcp.system.did.DidClient;
import org.eclipse.dataspacetck.dcp.system.generation.PresentationGenerator;
import org.eclipse.dataspacetck.dcp.system.message.DcpMessageBuilder;
import org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat;
import org.eclipse.dataspacetck.dcp.system.model.vc.VcContainer;
import org.eclipse.dataspacetck.dcp.system.model.vc.VerifiableCredential;
import org.eclipse.dataspacetck.dcp.system.service.Result;
import org.eclipse.dataspacetck.dcp.system.sts.SecureTokenServer;
import org.jetbrains.annotations.NotNull;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.io.InputStream;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;

import static java.util.Optional.ofNullable;
import static java.util.stream.Collectors.groupingBy;
import static java.util.stream.Collectors.toList;
import static java.util.stream.Collectors.toMap;
import static java.util.stream.Collectors.toSet;
import static org.eclipse.dataspacetck.dcp.system.generation.PresentationGenerator.PresentationFormat.JWT;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.ISSUER_METADATA_PATH;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.ISSUER_SERVICE_TYPE;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.PRESENTATION;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.PRESENTATION_DEFINITION;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.PRESENTATION_RESPONSE_MESSAGE;
import static org.eclipse.dataspacetck.dcp.system.message.DcpConstants.SCOPE;
import static org.eclipse.dataspacetck.dcp.system.service.Result.ErrorType.BAD_REQUEST;
import static org.eclipse.dataspacetck.dcp.system.service.Result.ErrorType.UNAUTHORIZED;
import static org.eclipse.dataspacetck.dcp.system.service.Result.failure;
import static org.eclipse.dataspacetck.dcp.system.service.Result.success;
import static org.eclipse.dataspacetck.dcp.system.util.CredentialParsers.credentialClaims;

/**
 * Implementation used for test verification.
 */
public class CredentialServiceImpl implements CredentialService {
    public static final Pattern DEFAULT_SCOPE_PATTERN = Pattern.compile(
            "org[.]eclipse[.]dspace[.]dcp[.]vc[.]type:(?<type>[^:]+)(?<suffix>:.+)?");
    private final SecureTokenServer secureTokenServer;
    private final String holderDid;
    private final Map<CredentialFormat, PresentationGenerator> generators;
    private final CredentialFormat defaultFormat;
    private final Map<String, List<VcContainer>> credentialsByType = new ConcurrentHashMap<>();
    private final List<ReceivedCredentialMessage> receivedCredentialMessages = new CopyOnWriteArrayList<>();
    private final TokenValidationService tokenService;
    private final ObjectMapper mapper;
    private final Pattern scopePattern;
    private CredentialService delegate;

    public CredentialServiceImpl(String holderDid,
                                 List<PresentationGenerator> generators,
                                 SecureTokenServer secureTokenServer,
                                 TokenValidationService tokenService,
                                 ObjectMapper mapper) {
        this(holderDid, generators, secureTokenServer, tokenService, mapper, DEFAULT_SCOPE_PATTERN);
    }

    public CredentialServiceImpl(String holderDid,
                                 List<PresentationGenerator> generators,
                                 SecureTokenServer secureTokenServer,
                                 TokenValidationService tokenService,
                                 ObjectMapper mapper,
                                 Pattern scopePattern) {
        this(holderDid, generators, secureTokenServer, tokenService, mapper, scopePattern, CredentialFormat.VC1_0_JWT);
    }

    /**
     * Creates the credential service.
     *
     * @param generators    the presentation generators, at most one per credential format
     * @param defaultFormat the format used to generate the presentation when there are no credentials to present
     */
    public CredentialServiceImpl(String holderDid,
                                 List<PresentationGenerator> generators,
                                 SecureTokenServer secureTokenServer,
                                 TokenValidationService tokenService,
                                 ObjectMapper mapper,
                                 Pattern scopePattern,
                                 CredentialFormat defaultFormat) {
        this.generators = generators.stream()
                .filter(g -> g.getFormat() == JWT)
                .collect(toMap(PresentationGenerator::getCredentialFormat, v -> v));
        this.defaultFormat = defaultFormat;
        this.holderDid = holderDid;
        this.secureTokenServer = secureTokenServer;
        this.tokenService = tokenService;
        this.mapper = mapper;
        this.scopePattern = validateScopePattern(scopePattern);
    }

    /**
     * The credential type is read from the {@code type} group, so a custom pattern must declare it.
     */
    static Pattern validateScopePattern(Pattern scopePattern) {
        if (!scopePattern.pattern().contains("(?<type>")) {
            throw new IllegalArgumentException("Scope pattern must declare a named group 'type': " + scopePattern.pattern());
        }
        return scopePattern;
    }

    @Override
    public Result<Map<String, Object>> presentationQueryMessage(String bearerDid, String accessToken, Map<String, Object> message) {
        if (delegate != null) {
            return delegate.presentationQueryMessage(bearerDid, accessToken, message);
        }
        var validationResult = secureTokenServer.validateReadToken(bearerDid, accessToken);
        if (validationResult.failed()) {
            return failure(validationResult.getFailure(), UNAUTHORIZED);
        }
        if (message.containsKey(PRESENTATION_DEFINITION) && message.containsKey(SCOPE)) {
            return failure("Request cannot contain both a scope and presentation definition", BAD_REQUEST);
        }
        var scopes = validationResult.getContent();
        return message.containsKey(PRESENTATION_DEFINITION) ? processPresentationQuery(message, scopes, bearerDid)
                : processScopeQuery(message, scopes, bearerDid);
    }

    @Override
    public Result<Void> writeCredentials(String idTokenJwt, Map<String, Object> credentialMessage) {
        if (delegate != null) {
            return delegate.writeCredentials(idTokenJwt, credentialMessage);
        }
        var validationResult = secureTokenServer.validateWrite(idTokenJwt, tokenService);
        if (validationResult.failed()) {
            return failure(validationResult.getFailure(), UNAUTHORIZED);
        }

        receivedCredentialMessages.add(new ReceivedCredentialMessage(credentialMessage, idTokenJwt));

        return storeCredentials(credentialMessage);
    }

    @Override
    public Result<Void> offerCredentials(String idTokenJwt, InputStream body) {
        if (delegate != null) {
            return delegate.offerCredentials(idTokenJwt, body);
        }
        var validationResult = secureTokenServer.validateWrite(idTokenJwt, tokenService);
        if (validationResult.failed()) {
            return failure(validationResult.getFailure(), UNAUTHORIZED);
        }

        try {
            var message = mapper.readValue(body, CredentialOfferMessage.class);
            if (!message.validate()) {
                return failure("Invalid message", BAD_REQUEST);
            }

            return validateIdOnlyOffers(message);
        } catch (JacksonException e) {
            return failure("Invalid JSON: " + e.getMessage(), BAD_REQUEST);
        }
    }

    /**
     * Credential objects that only contain an id reference must be resolvable against the issuer's metadata.
     */
    private Result<Void> validateIdOnlyOffers(CredentialOfferMessage message) {
        var idOnlyOffers = message.getCredentials().stream()
                .filter(credentialObject -> credentialObject.getType() == null && credentialObject.getCredentialType() == null)
                .toList();
        if (idOnlyOffers.isEmpty()) {
            return success();
        }
        var supportedIds = resolveSupportedCredentialIds(message.getIssuer());
        if (supportedIds.failed()) {
            return failure(supportedIds.getFailure(), BAD_REQUEST);
        }
        var unknownIds = idOnlyOffers.stream()
                .map(CredentialObject::getId)
                .filter(id -> !supportedIds.getContent().contains(id))
                .toList();
        return unknownIds.isEmpty() ? success() : failure("Credential object ids not found in issuer metadata: " + unknownIds, BAD_REQUEST);
    }

    private Result<Set<String>> resolveSupportedCredentialIds(String issuerDid) {
        try {
            var didDocument = new DidClient(false).resolveDocument(issuerDid);
            var serviceEntry = didDocument.getServiceEntry(ISSUER_SERVICE_TYPE);
            var request = new Request.Builder().url(serviceEntry.serviceEndpoint() + ISSUER_METADATA_PATH).get().build();
            try (var response = new OkHttpClient().newCall(request).execute()) {
                if (!response.isSuccessful()) {
                    return failure("Error resolving issuer metadata: HTTP " + response.code());
                }
                var metadata = mapper.readValue(response.body().byteStream(), IssuerMetadata.class);
                return success(metadata.credentialsSupported().stream().map(CredentialObject::getId).collect(toSet()));
            }
        } catch (Exception e) {
            return failure("Error resolving issuer metadata: " + e.getMessage());
        }
    }

    private record IssuerMetadata(Collection<CredentialObject> credentialsSupported) {
    }

    @Override
    public Collection<VcContainer> getCredentials() {
        if (delegate != null) {
            return delegate.getCredentials();
        }
        return credentialsByType.values().stream().flatMap(Collection::stream).toList();
    }

    @Override
    public Collection<ReceivedCredentialMessage> getReceivedCredentialMessages() {
        if (delegate != null) {
            return delegate.getReceivedCredentialMessages();
        }
        return List.copyOf(receivedCredentialMessages);
    }

    @Override
    public void withDelegate(CredentialService delegate) {
        this.delegate = delegate;
    }

    @NotNull
    private Result<Void> storeCredentials(Map<String, Object> credentialMessage) {
        var message = mapper.convertValue(credentialMessage, CredentialMessage.class);
        if (!message.validate()) {
            return failure("Invalid message", BAD_REQUEST);
        }
        message.getCredentials()
                .forEach(cred -> {
                    var format = CredentialFormat.fromProfile(cred.format())
                            .orElseThrow(() -> new IllegalArgumentException("Unknown format: " + cred.format()));
                    var container = new VcContainer(cred.credentialType(), cred.payload(), createCredential(cred), format);
                    credentialsByType.computeIfAbsent(cred.credentialType(), k -> new ArrayList<>()).add(container);
                });
        return success();
    }

    private VerifiableCredential createCredential(CredentialMessage.CredentialContainer cred) {

        try {
            var claims = credentialClaims(SignedJWT.parse(cred.payload()).getJWTClaimsSet());
            return mapper.convertValue(claims, VerifiableCredential.class);
        } catch (ParseException e) {
            throw new RuntimeException(e);
        }
    }

    private Result<Map<String, Object>> processScopeQuery(Map<String, Object> message, List<String> scopes, String audience) {
        @SuppressWarnings("unchecked")
        var requestedScopes = (List<String>) message.get(SCOPE);
        var scopeTypes = new ArrayList<String>();
        for (var requestedScope : requestedScopes) {
            var matcher = scopePattern.matcher(requestedScope);
            if (!matcher.matches()) {
                return failure("Invalid scope type: " + requestedScope);
            }
            var type = matcher.group("type");
            scopeTypes.add(type);
        }
        var credentials = scopeTypes.stream()
                .flatMap(c -> ofNullable(credentialsByType.get(c)).stream().flatMap(Collection::stream))
                .filter(Objects::nonNull)
                .toList();
        // technically, responding with an empty credentials array is nonsensical, but allowed
        // if (credentials.isEmpty()) {
        //    return failure("No credentials found", NOT_FOUND);
        // }
        for (var container : credentials) {
            boolean found = false;
            for (var type : container.credential().getType()) {
                if (scopes.stream().anyMatch(scope -> scope.startsWith(type))) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                return failure("Access denied", UNAUTHORIZED);
            }
        }
        return processBaseMessage(credentials, audience);
    }

    private Result<Map<String, Object>> processPresentationQuery(Map<String, Object> message, List<String> scopes, String audience) {
        return processBaseMessage(List.of(), audience);
    }

    private Result<Map<String, Object>> processBaseMessage(List<VcContainer> credentials, String audience) {
        // credentials of different formats cannot be mixed in the same presentation: create one presentation per format
        var credentialsByFormat = credentials.stream()
                .collect(groupingBy(VcContainer::format, LinkedHashMap::new, toList()));
        if (credentialsByFormat.isEmpty()) {
            credentialsByFormat.put(defaultFormat, List.of());
        }
        var presentations = new ArrayList<String>();
        for (var entry : credentialsByFormat.entrySet()) {
            var generator = generators.get(entry.getKey());
            if (generator == null) {
                return failure("No presentation generator for credential format: " + entry.getKey().profileString);
            }
            var presentation = generator.generatePresentation(audience, holderDid, entry.getValue());
            if (presentation.failed()) {
                return failure(presentation.getFailure());
            }
            presentations.add(presentation.getContent());
        }
        var response = DcpMessageBuilder.newInstance()
                .type(PRESENTATION_RESPONSE_MESSAGE)
                .property(PRESENTATION, presentations)
                .build();
        return success(response);
    }


}
