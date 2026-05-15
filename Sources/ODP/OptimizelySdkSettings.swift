//
// Copyright 2022-2023, Optimizely, Inc. and contributors 
// 
// Licensed under the Apache License, Version 2.0 (the "License");  
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at   
// 
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

import Foundation
import CommonCrypto

public protocol OptimizelyPersistenceKeyStrategy {
    func datafileStoreName(sdkKey: String) -> String
    func datafileCacheKey(sdkKey: String) -> String
    func lastModifiedKey(sdkKey: String) -> String
    func odpEventQueueStoreName(sdkKey: String) -> String
}

public struct DefaultPersistenceKeyStrategy: OptimizelyPersistenceKeyStrategy {
    public init() {}

    public func datafileStoreName(sdkKey: String) -> String {
        return sdkKey
    }

    public func datafileCacheKey(sdkKey: String) -> String {
        return sdkKey
    }

    public func lastModifiedKey(sdkKey: String) -> String {
        return "OPTLastModified-" + sdkKey
    }

    public func odpEventQueueStoreName(sdkKey: String) -> String {
        return "OPTEvent-ODP-\(sdkKey)"
    }
}

public struct SecureHashPersistenceKeyStrategy: OptimizelyPersistenceKeyStrategy {
    let namespace: String

    public init(namespace: String = "optly") {
        self.namespace = namespace
    }

    public func datafileStoreName(sdkKey: String) -> String {
        return "OPTDatafile-\(hash(input: "datafile-store", sdkKey: sdkKey))"
    }

    public func datafileCacheKey(sdkKey: String) -> String {
        return "OPTDatafileKey-\(hash(input: "datafile-key", sdkKey: sdkKey))"
    }

    public func lastModifiedKey(sdkKey: String) -> String {
        return "OPTLastModified-\(hash(input: "last-modified", sdkKey: sdkKey))"
    }

    public func odpEventQueueStoreName(sdkKey: String) -> String {
        return "OPTEvent-ODP-\(hash(input: "odp-event-queue", sdkKey: sdkKey))"
    }

    private func hash(input: String, sdkKey: String) -> String {
        let raw = "\(namespace):\(input):\(sdkKey)"
        return sha256Hex(raw)
    }

    private func sha256Hex(_ value: String) -> String {
        let data = Data(value.utf8)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { bytes in
            _ = CC_SHA256(bytes.baseAddress, CC_LONG(data.count), &digest)
        }

        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

public struct OptimizelySdkSettings {
    /// The maximum size of audience segments cache - cache is disabled if this is set to zero.
    let segmentsCacheSize: Int
    /// The timeout in seconds of audience segments cache - timeout is disabled if this is set to zero.
    let segmentsCacheTimeoutInSecs: Int
    /// The timeout in seconds of odp segment fetch - OS default timeout will be used if this is set to zero.
    let timeoutForSegmentFetchInSecs: Int
    /// The timeout in seconds of odp event dispatch - OS default timeout will be used if this is set to zero.
    let timeoutForOdpEventInSecs: Int
    /// ODP features are disabled if this is set to true.
    let disableOdp: Bool
    /// VUID is enabled if this is set to true.
    let enableVuid: Bool
    /// Use hashed persistence identifiers instead of raw sdkKey values.
    let enableSecurePersistence: Bool
    /// Strategy for deriving persistence identifiers from sdkKey.
    let persistenceKeyStrategy: OptimizelyPersistenceKeyStrategy
    
    /// Optimizely SDK Settings
    ///
    /// - Parameters:
    ///   - segmentsCacheSize: The maximum size of audience segments cache (optional. default = 100). Set to zero to disable caching.
    ///   - segmentsCacheTimeoutInSecs: The timeout in seconds of audience segments cache (optional. default = 600). Set to zero to disable timeout.
    ///   - timeoutForSegmentFetchInSecs: The timeout in seconds of odp segment fetch (optional. default = 10) - OS default timeout will be used if this is set to zero.
    ///   - timeoutForOdpEventInSecs: The timeout in seconds of odp event dispatch (optional. default = 10) - OS default timeout will be used if this is set to zero.
    ///   - disableOdp: Set this flag to true (default = false) to disable ODP features
    ///   - enableVuid: Set this flag to true (default = false) to enable vuid.
    ///   - enableSecurePersistence: Set this flag to true (default = false) to enable secure persistence key derivation.
    ///   - persistenceKeyStrategy: Optional custom persistence key derivation strategy.
    ///   - sdkName: Set this flag to override sdkName included in events
    ///   - sdkVersion: Set this flag to override sdkVersion included in events
    public init(segmentsCacheSize: Int = 100,
                segmentsCacheTimeoutInSecs: Int = 600,
                timeoutForSegmentFetchInSecs: Int = 10,
                timeoutForOdpEventInSecs: Int = 10,
                disableOdp: Bool = false,
                enableVuid: Bool = false,
                enableSecurePersistence: Bool = false,
                persistenceKeyStrategy: OptimizelyPersistenceKeyStrategy? = nil,
                sdkName: String? = nil,
                sdkVersion: String? = nil) {
        self.segmentsCacheSize = segmentsCacheSize
        self.segmentsCacheTimeoutInSecs = segmentsCacheTimeoutInSecs
        self.timeoutForSegmentFetchInSecs = timeoutForSegmentFetchInSecs
        self.timeoutForOdpEventInSecs = timeoutForOdpEventInSecs
        self.disableOdp = disableOdp
        self.enableVuid = enableVuid
        self.enableSecurePersistence = enableSecurePersistence
        self.persistenceKeyStrategy = persistenceKeyStrategy ?? (enableSecurePersistence ? SecureHashPersistenceKeyStrategy() : DefaultPersistenceKeyStrategy())
        if let _sdkName = sdkName, !_sdkName.isEmpty {
            Utils.swiftSdkClientName = _sdkName
        }
        if let _sdkVersion = sdkVersion, !_sdkVersion.isEmpty {
            Utils.sdkVersion = _sdkVersion
        }
    }
}
