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

package org.eclipse.dataspacetck.dcp.system.model.vc;

import java.util.Arrays;
import java.util.Optional;

/**
 * Verifiable credential formats, identified by the DCP profile they belong to.
 */
public enum CredentialFormat {
    /**
     * VC Data Model 1.1 secured as JWT ({@code vc} claim), revocation through StatusList2021.
     */
    VC1_0_JWT("vc11-sl2021/jwt", "statuslist2021"),
    /**
     * VC Data Model 2.0 secured with JOSE (VC-JOSE-COSE), revocation through BitstringStatusList.
     */
    VC2_0_JOSE("vc20-bssl/jwt", "bitstringstatuslist");

    public final String profileString;
    public final String revocationListType;

    CredentialFormat(String profileString, String revocationListType) {
        this.profileString = profileString;
        this.revocationListType = revocationListType;
    }

    /**
     * Returns the format matching the given DCP profile string, e.g. {@code vc20-bssl/jwt}.
     */
    public static Optional<CredentialFormat> fromProfile(String profile) {
        return Arrays.stream(values()).filter(f -> f.profileString.equals(profile)).findFirst();
    }
}
