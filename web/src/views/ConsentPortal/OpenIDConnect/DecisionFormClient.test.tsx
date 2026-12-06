// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { fireEvent, render, screen } from "@testing-library/react";

import DecisionFormClient from "@views/ConsentPortal/OpenIDConnect/DecisionFormClient";

vi.mock("react-i18next", () => ({
    useTranslation: () => ({ t: (key: string) => key }),
}));

it("renders the client description as the name", () => {
    render(<DecisionFormClient client_id={"test-client"} client_description={"Test Client"} />);

    expect(screen.getByText("Test Client")).toBeInTheDocument();
});

it("renders the client id alongside the description", () => {
    render(<DecisionFormClient client_id={"test-client"} client_description={"Test Client"} />);

    expect(screen.getByText("test-client")).toBeInTheDocument();
});

it("renders the client id as the name when the description is empty", () => {
    render(<DecisionFormClient client_id={"test-client"} client_description={""} />);

    expect(screen.getByTestId("openid-consent-client-name")).toHaveTextContent("test-client");
});

it("does not repeat the client id when the description is empty", () => {
    render(<DecisionFormClient client_id={"test-client"} client_description={""} />);

    expect(screen.getAllByText("test-client")).toHaveLength(1);
});

it("does not render a logo when no logo uri is provided", () => {
    render(<DecisionFormClient client_id={"test-client"} client_description={"Test Client"} />);

    expect(screen.queryByRole("img")).toBeNull();
});

it("renders the logo with the client description as the alt text", () => {
    render(
        <DecisionFormClient
            client_id={"test-client"}
            client_description={"Test Client"}
            client_logo_uri={"https://example.com/logo.png"}
        />,
    );

    const logo = screen.getByRole("img");

    expect(logo).toHaveAttribute("src", "https://example.com/logo.png");
    expect(logo).toHaveAttribute("alt", "Test Client");
});

it("renders the logo with the client id as the alt text when the description is empty", () => {
    render(
        <DecisionFormClient
            client_id={"test-client"}
            client_description={""}
            client_logo_uri={"https://example.com/logo.png"}
        />,
    );

    expect(screen.getByRole("img")).toHaveAttribute("alt", "test-client");
});

it("falls back to the placeholder icon when the logo fails to load", () => {
    const { container } = render(
        <DecisionFormClient
            client_id={"test-client"}
            client_description={"Test Client"}
            client_logo_uri={"https://example.com/logo.png"}
        />,
    );

    fireEvent.error(screen.getByRole("img"));

    expect(screen.queryByRole("img")).toBeNull();
    expect(container.querySelector("svg")).not.toBeNull();
});

it("says a client of a Client ID Metadata Document isn't pre-registered, and when it returns to the computer", () => {
    render(
        <DecisionFormClient
            client_id="https://claude.ai/client.json"
            client_description="claude.ai"
            metadata_document_host="claude.ai"
            loopback
        />,
    );

    expect(screen.getByTestId("openid-consent-client-metadata-document-host")).toHaveTextContent(
        "Not a pre-registered app, identified by {{host}}",
    );
    expect(screen.getByTestId("openid-consent-client-loopback")).toBeInTheDocument();
});

it("shows no note for a registered client", () => {
    render(<DecisionFormClient client_id="app" client_description="App" />);

    expect(screen.queryByTestId("openid-consent-client-metadata-document-host")).not.toBeInTheDocument();
    expect(screen.queryByTestId("openid-consent-client-loopback")).not.toBeInTheDocument();
});

it("never shows a logo for a client of a Client ID Metadata Document", () => {
    render(
        <DecisionFormClient
            client_id="https://claude.ai/client.json"
            client_description="claude.ai"
            client_logo_uri="https://claude.ai/logo.png"
            metadata_document_host="claude.ai"
        />,
    );

    expect(screen.queryByRole("img")).toBeNull();
});
