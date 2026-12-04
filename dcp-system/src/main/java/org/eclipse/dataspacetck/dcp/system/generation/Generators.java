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

import org.eclipse.dataspacetck.dcp.system.crypto.KeyService;
import org.eclipse.dataspacetck.dcp.system.model.vc.CredentialFormat;

/**
 * Creates the credential and presentation generators matching a {@link CredentialFormat}.
 */
public final class Generators {

    private Generators() {
    }

    /**
     * Creates a generator that issues credentials in the given format.
     */
    public static CredentialGenerator credentialGenerator(CredentialFormat format, String issuerDid, KeyService keyService) {
        return switch (format) {
            case VC1_0_JWT -> new JwtCredentialGenerator(issuerDid, keyService);
            case VC2_0_JOSE -> new Vc20JoseCredentialGenerator(issuerDid, keyService);
        };
    }

    /**
     * Creates a generator that presents credentials of the given format.
     */
    public static PresentationGenerator presentationGenerator(CredentialFormat format, String holderDid, KeyService keyService) {
        return switch (format) {
            case VC1_0_JWT -> new JwtPresentationGenerator(holderDid, keyService);
            case VC2_0_JOSE -> new Vc20JosePresentationGenerator(holderDid, keyService);
        };
    }
}
