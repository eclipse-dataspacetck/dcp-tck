/*
 *  Copyright (c) 2024 Metaform Systems, Inc.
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

package org.eclipse.dataspacetck.dcp.system;

import org.eclipse.dataspacetck.core.spi.system.ServiceConfiguration;
import org.eclipse.dataspacetck.core.spi.system.ServiceResolver;
import org.eclipse.dataspacetck.core.spi.system.SystemConfiguration;
import org.eclipse.dataspacetck.core.spi.system.SystemLauncher;
import org.eclipse.dataspacetck.dcp.system.annotation.AuthToken;
import org.eclipse.dataspacetck.dcp.system.annotation.Credential;
import org.eclipse.dataspacetck.dcp.system.annotation.Did;
import org.eclipse.dataspacetck.dcp.system.annotation.Holder;
import org.eclipse.dataspacetck.dcp.system.annotation.HolderPid;
import org.eclipse.dataspacetck.dcp.system.annotation.IssueCredentials;
import org.eclipse.dataspacetck.dcp.system.annotation.Issuer;
import org.eclipse.dataspacetck.dcp.system.annotation.MultiVm;
import org.eclipse.dataspacetck.dcp.system.annotation.NoCapability;
import org.eclipse.dataspacetck.dcp.system.annotation.ThirdParty;
import org.eclipse.dataspacetck.dcp.system.annotation.TriggerEndpoint;
import org.eclipse.dataspacetck.dcp.system.annotation.Verifier;
import org.eclipse.dataspacetck.dcp.system.assembly.BaseAssembly;
import org.eclipse.dataspacetck.dcp.system.assembly.ServiceAssembly;
import org.eclipse.dataspacetck.dcp.system.crypto.KeyService;
import org.eclipse.dataspacetck.dcp.system.cs.CredentialService;
import org.eclipse.dataspacetck.dcp.system.did.DidService;
import org.eclipse.dataspacetck.dcp.system.generation.Generators;
import org.eclipse.dataspacetck.dcp.system.issuer.IssuerService;
import org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat;
import org.eclipse.dataspacetck.dcp.system.model.vc.VcContainer;
import org.eclipse.dataspacetck.dcp.system.profile.ScopeConfiguration;
import org.eclipse.dataspacetck.dcp.system.revocation.CredentialRevocationService;
import org.jetbrains.annotations.Nullable;

import java.lang.annotation.Annotation;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static org.eclipse.dataspacetck.core.api.system.SystemsConstants.TCK_PREFIX;
import static org.eclipse.dataspacetck.dcp.system.util.Parsers.parseTestMethodName;

/**
 * Instantiates and bootstraps a DCP test fixture. The test fixture consists of immutable base services and services which
 * are instantiated per test.
 */
public class DcpSystemLauncher implements SystemLauncher {
    private static final String HOLDER_PID_PROPERTY = TCK_PREFIX + ".credentials.correlation.id";

    private final Map<String, ServiceAssembly> serviceAssemblies = new ConcurrentHashMap<>();
    private BaseAssembly baseAssembly;

    @Override
    public void start(SystemConfiguration configuration) {
        baseAssembly = new BaseAssembly(configuration);
    }

    @Override
    public <T> boolean providesService(Class<T> type) {
        return type.isAssignableFrom(CredentialService.class) ||
                type.isAssignableFrom(CredentialRevocationService.class) ||
                type.isAssignableFrom(IssuerService.class) ||
                type.isAssignableFrom(DidService.class) ||
                type.isAssignableFrom(String.class) ||
                type.isAssignableFrom(KeyService.class) ||
                type.isAssignableFrom(ScopeConfiguration.class) ||
                type.isAssignableFrom(VcContainer.class) ||
                type.isAssignableFrom(CredentialFormat.class);
    }

    @Nullable
    @Override
    public <T> T getService(Class<T> type, ServiceConfiguration configuration, ServiceResolver resolver) {
        var scopeId = configuration.getScopeId();
        var assembly = serviceAssemblies.computeIfAbsent(scopeId, id -> new ServiceAssembly(baseAssembly, resolver, configuration));
        if (type.isAssignableFrom(CredentialService.class)) {
            return type.cast(assembly.getCredentialService());
        } else if (type.isAssignableFrom(CredentialFormat.class)) {
            return type.cast(baseAssembly.getCredentialFormat());
        } else if (type.isAssignableFrom(CredentialRevocationService.class)) {
            return type.cast(assembly.getRevocationService());
        } else if (type.isAssignableFrom(ScopeConfiguration.class)) {
            return type.cast(assembly.getScopeConfiguration());
        } else if (type.isAssignableFrom(IssuerService.class)) {
            return type.cast(assembly.getIssuerService());
        } else if (type.isAssignableFrom(VcContainer.class)) {
            if (hasAnnotation(Credential.class, configuration)) {
                var gen = Generators.credentialGenerator(baseAssembly.getCredentialFormat(), baseAssembly.getIssuerDid(), baseAssembly.getIssuerKeyService());
                var credentialType = getAnnotation(Credential.class, configuration);
                if (credentialType.isPresent()) {
                    return type.cast(assembly.createVcContainer(baseAssembly.getIssuerDid(), baseAssembly.getHolderDid(), gen, credentialType.get().value()));
                }
            }
        } else if (type.isAssignableFrom(KeyService.class)) {
            if (hasAnnotation(Verifier.class, configuration)) {
                return type.cast(baseAssembly.getVerifierKeyService());
            } else if (hasAnnotation(Holder.class, configuration)) {
                return type.cast(baseAssembly.getHolderKeyService());
            } else if (hasAnnotation(ThirdParty.class, configuration)) {
                return type.cast(baseAssembly.getThirdPartyKeyService());
            } else if (hasAnnotation(Issuer.class, configuration)) {
                return type.cast(baseAssembly.getIssuerKeyService());
            } else if (hasAnnotation(NoCapability.class, configuration)) {
                return type.cast(baseAssembly.getNoCapabilityKeyService());
            } else if (hasAnnotation(MultiVm.class, configuration)) {
                return type.cast(baseAssembly.getMultiVmKeyService());
            }
        } else if (type.isAssignableFrom(DidService.class)) {
            if (hasAnnotation(Verifier.class, configuration)) {
                return type.cast(baseAssembly.getVerifierDidService());
            } else if (hasAnnotation(Holder.class, configuration)) {
                return type.cast(baseAssembly.getHolderDidService());
            } else if (hasAnnotation(ThirdParty.class, configuration)) {
                return type.cast(baseAssembly.getThirdPartyDidService());
            } else if (hasAnnotation(Issuer.class, configuration)) {
                return type.cast(baseAssembly.getIssuerDidService());
            }
        } else if (type.isAssignableFrom(String.class)) {
            if (hasAnnotation(AuthToken.class, configuration)) {
                return createAuthToken(type, configuration, assembly);
            }
            if (hasAnnotation(HolderPid.class, configuration)) {
                return type.cast(resolveHolderPid(configuration, baseAssembly.getHolderPid()));
            }
            if (hasAnnotation(TriggerEndpoint.class, configuration)) {
                return type.cast(baseAssembly.getVerifierTriggerEndpoint());
            }

            var did = getAnnotation(Did.class, configuration);
            if (did.isPresent()) {
                switch (did.get().value()) {
                    case HOLDER -> {
                        return type.cast(baseAssembly.getHolderDid());
                    }
                    case VERIFIER -> {
                        return type.cast(baseAssembly.getVerifierDid());
                    }
                    case THIRD_PARTY -> {
                        return type.cast(baseAssembly.getThirdPartyDid());
                    }
                    case ISSUER -> {
                        return type.cast(baseAssembly.getIssuerDid());
                    }
                    case NO_CAPABILITY -> {
                        return type.cast(baseAssembly.getNoCapabilityDid());
                    }
                    case MULTI_VM -> {
                        return type.cast(baseAssembly.getMultiVmDid());
                    }
                    default -> throw new UnsupportedOperationException("Unsupported DID role: " + did.get().value());
                }
            }
        }
        return SystemLauncher.super.getService(type, configuration, resolver);
    }

    @Override
    public void beforeExecution(ServiceConfiguration configuration, ServiceResolver resolver) {
        if (hasAnnotation(IssueCredentials.class, configuration)) {
            var correlation = resolveHolderPid(configuration, baseAssembly.getHolderPid());
            serviceAssemblies.get(configuration.getScopeId()).issueCredentials(baseAssembly, correlation);
        }
    }

    /**
     * Resolves the holder PID for the test in scope, letting a single test override the run-wide correlation id via
     * {@code dataspacetck.credentials.correlation.id.<testMethodName>}.
     * <p>
     * This exists because a holder PID is a correlation id the system under test must already know about, and an
     * implementation that closes a request once it is fulfilled cannot serve every test from one id.
     *
     * @param configuration    the configuration of the injection point, whose scope id identifies the test.
     * @param defaultHolderPid the run-wide value to use when the test declares no override.
     */
    static String resolveHolderPid(ServiceConfiguration configuration, String defaultHolderPid) {
        return parseTestMethodName(configuration.getScopeId())
                .map(name -> configuration.getPropertyAsString(HOLDER_PID_PROPERTY + "." + name, null))
                .filter(Objects::nonNull)
                .orElse(defaultHolderPid);
    }

    private <T> T createAuthToken(Class<T> type, ServiceConfiguration configuration, ServiceAssembly assembly) {
        var scopes = Arrays.stream(getAnnotation(AuthToken.class, configuration).orElseThrow().value())
                .map(assembly.getScopeConfiguration()::mapToConfiguredScope)
                .toList();
        var tokenResult = assembly.getStsClient().obtainReadToken(baseAssembly.getVerifierDid(), scopes);
        if (tokenResult.failed()) {
            throw new AssertionError(tokenResult.getFailure());
        }
        return type.cast(tokenResult.getContent());
    }

    private boolean hasAnnotation(Class<? extends Annotation> annotation, ServiceConfiguration configuration) {
        return configuration.getAnnotations().stream().anyMatch(a -> a.annotationType().equals(annotation));
    }

    @SuppressWarnings({"unchecked", "SameParameterValue"})
    private <A extends Annotation> Optional<A> getAnnotation(Class<A> annotation, ServiceConfiguration configuration) {
        return (Optional<A>) configuration.getAnnotations().stream()
                .filter(a -> a.annotationType().equals(annotation))
                .findFirst();
    }
}
