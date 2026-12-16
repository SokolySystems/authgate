import AuthenticationServices
import Foundation
#if canImport(UIKit)
import UIKit

/// Runs OIDC sign-in on UIKit platforms: attempts native platform passkey authentication
/// (`ASAuthorizationController`) first, and falls back automatically to `ASWebAuthenticationSession`
/// when the server or local authenticator defers to web login.
@MainActor
public final class AuthgateWebSignIn: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?
    private var passkeyController: AuthgatePasskeyController?

    override public init() {}

    /// Signs in and stores the session's tokens. Throws on cancel or failure.
    /// When `preferNativePasskey` is true (default), attempts native passkey challenge ->
    /// `ASAuthorizationController` -> authorize -> `/oidc/token` first, falling back to an
    /// ephemeral `ASWebAuthenticationSession` + `prompt=login` when the server or authenticator
    /// requests web fallback.
    public func signIn(
        settings: OidcSettings,
        into oidc: OidcSession,
        prefersEphemeralWebBrowserSession: Bool = true,
        prompt: String? = "login",
        extraQueryItems: [URLQueryItem] = [],
        preferNativePasskey: Bool = true
    ) async throws {
        if preferNativePasskey {
            let passkeyClient = OidcPasskeyClient(settings: settings)
            let controller = AuthgatePasskeyController()
            passkeyController = controller
            defer { passkeyController = nil }

            let result = try await passkeyClient.signIn(
                prompt: prompt,
                extraQueryItems: extraQueryItems
            ) { challenge in
                try await controller.performAssertion(for: challenge)
            }
            if case let .signedIn(tokens) = result {
                await oidc.signedIn(with: tokens)
                return
            }
        }

        try await signInWithWeb(
            settings: settings,
            into: oidc,
            prefersEphemeralWebBrowserSession: prefersEphemeralWebBrowserSession,
            prompt: prompt,
            extraQueryItems: extraQueryItems
        )
    }

    /// Runs the browser step of OIDC sign-in (`ASWebAuthenticationSession`) and exchanges the code.
    public func signInWithWeb(
        settings: OidcSettings,
        into oidc: OidcSession,
        prefersEphemeralWebBrowserSession: Bool = true,
        prompt: String? = "login",
        extraQueryItems: [URLQueryItem] = []
    ) async throws {
        let client = OidcClient(settings: settings)
        let request = client.makeAuthorizationRequest(prompt: prompt, extraQueryItems: extraQueryItems)
        let callback: URL = try await withCheckedThrowingContinuation { cont in
            let scheme = settings.redirectUri.scheme ?? ""
            let done: ASWebAuthenticationSession.CompletionHandler = { url, error in
                if let url { cont.resume(returning: url) } else { cont.resume(throwing: error ?? OidcError.missingCode) }
            }
            let s: ASWebAuthenticationSession
            if #available(iOS 17.4, macOS 14.4, *) {
                s = ASWebAuthenticationSession(url: request.url, callback: .customScheme(scheme), completionHandler: done)
            } else {
                s = ASWebAuthenticationSession(url: request.url, callbackURLScheme: scheme, completionHandler: done)
            }
            s.prefersEphemeralWebBrowserSession = prefersEphemeralWebBrowserSession
            s.presentationContextProvider = self
            session = s
            s.start()
        }
        let code = try client.code(from: callback, for: request)
        let tokens = try await client.exchange(code: code, for: request)
        await oidc.signedIn(with: tokens)
    }

    public func presentationAnchor(for _: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { ($0 as? UIWindowScene)?.keyWindow }
            .first ?? ASPresentationAnchor()
    }
}
#endif
