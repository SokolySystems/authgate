import AuthenticationServices
import Foundation
#if canImport(UIKit)
import UIKit

/// Runs the browser step of OIDC sign-in (`ASWebAuthenticationSession`): the identity provider's
/// page asks for the passkey, then redirects to the app's callback scheme.
@MainActor
public final class AuthgateWebSignIn: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    override public init() {}

    /// Signs in and stores the session's tokens. Throws on cancel or failure.
    /// Defaults to an ephemeral browser session + `prompt=login` so signing out requires a fresh
    /// passkey authentication instead of silently reusing an earlier Safari SSO cookie.
    public func signIn(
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
