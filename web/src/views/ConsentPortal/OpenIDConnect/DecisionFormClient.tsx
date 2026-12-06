// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";

import { AppWindow } from "lucide-react";
import { useTranslation } from "react-i18next";

export interface Props {
    client_id: string;
    client_description: string;
    client_logo_uri?: string;
    metadata_document_host?: string;
    loopback?: boolean;
}

function DecisionFormClient({
    client_description,
    client_id,
    client_logo_uri,
    loopback,
    metadata_document_host,
}: Props) {
    const { t: translate } = useTranslation(["consent"]);

    const [logoLoadError, setLogoLoadError] = useState(false);

    const named = client_description !== "";

    return (
        <div className="flex w-full flex-col items-center justify-center gap-1.5 text-center">
            <span className="flex size-24 shrink-0 items-center justify-center overflow-hidden text-muted-foreground">
                {client_logo_uri && !metadata_document_host && !logoLoadError ? (
                    <img
                        id={"openid-consent-client-logo"}
                        src={client_logo_uri}
                        alt={named ? client_description : client_id}
                        onError={() => setLogoLoadError(true)}
                        className="size-full object-contain"
                    />
                ) : (
                    <AppWindow className="size-14" />
                )}
            </span>
            <span className="min-w-0 max-w-full">
                <span
                    id={"openid-consent-client-name"}
                    data-testid={"openid-consent-client-name"}
                    className="block truncate font-semibold"
                >
                    {named ? client_description : client_id}
                </span>
                {named ? (
                    <span
                        id={"openid-consent-client-id"}
                        className="block truncate font-mono text-xs text-muted-foreground"
                        title={translate("Client ID", { client_id }) || `Client ID: ${client_id}`}
                    >
                        {client_id}
                    </span>
                ) : null}
                {metadata_document_host ? (
                    <span
                        id={"openid-consent-client-metadata-document-host"}
                        data-testid={"openid-consent-client-metadata-document-host"}
                        className="block text-xs text-amber-700 dark:text-amber-400"
                    >
                        {translate("Not a pre-registered app, identified by {{host}}", {
                            host: metadata_document_host,
                        })}
                    </span>
                ) : null}
                {metadata_document_host && loopback ? (
                    <span
                        id={"openid-consent-client-loopback"}
                        data-testid={"openid-consent-client-loopback"}
                        className="block text-xs text-amber-700 dark:text-amber-400"
                    >
                        {translate("This app returns to your own computer")}
                    </span>
                ) : null}
            </span>
        </div>
    );
}

export default DecisionFormClient;
