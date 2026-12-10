// SPDX-License-Identifier: GPL-3.0-only
import CoreGraphics
import Foundation

/// Olay dinleyicisinin (event tap) olay akışına takıldığı nokta.
public enum EventTapLocation: String, Sendable, Equatable, Hashable, Codable {
    case hid
    case session
    case annotatedSession
    case unknown

    /// Ham `CGEventTapLocation` değerini eşler; tanınmayan değerler `.unknown` olur.
    public init(rawLocation: UInt32) {
        switch rawLocation {
        case CGEventTapLocation.cghidEventTap.rawValue: self = .hid
        case CGEventTapLocation.cgSessionEventTap.rawValue: self = .session
        case CGEventTapLocation.cgAnnotatedSessionEventTap.rawValue: self = .annotatedSession
        default: self = .unknown
        }
    }
}

/// Dinleyicinin olayları değiştirebilen etkin süzgeç mi, yoksa yalnızca dinleyen edilgen gözlemci mi olduğu.
public enum EventTapMode: String, Sendable, Equatable, Hashable, Codable {
    case activeFilter
    case listenOnly
    case unknown

    /// Ham `CGEventTapOptions` değerini eşler; tanınmayan değerler `.unknown` olur.
    public init(rawOptions: UInt32) {
        switch rawOptions {
        case CGEventTapOptions.defaultTap.rawValue: self = .activeFilter
        case CGEventTapOptions.listenOnly.rawValue: self = .listenOnly
        default: self = .unknown
        }
    }
}

/// Kurulu tek bir Quartz olay dinleyicisinin ham, yerelleştirilmemiş özeti.
public struct EventTapInfo: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let tapID: UInt32
    /// Dinleyiciyi kuran sürecin PID değeri.
    public let tappingPID: Int32
    /// Dinlenen sürecin PID değeri; `0` tüm süreçler (sistem geneli) demektir.
    public let targetPID: Int32
    /// İlgilenilen olay türlerinin bit maskesi (`CGEventMask`).
    public let eventsOfInterest: UInt64
    public let isEnabled: Bool
    public let mode: EventTapMode
    public let location: EventTapLocation

    public var id: UInt32 { tapID }
    public var isSystemWide: Bool { targetPID == 0 }
    public var coversKeyboardEvents: Bool { EventTapList.coversKeyboardEvents(eventsOfInterest) }

    public init(
        tapID: UInt32,
        tappingPID: Int32,
        targetPID: Int32,
        eventsOfInterest: UInt64,
        isEnabled: Bool,
        mode: EventTapMode,
        location: EventTapLocation
    ) {
        self.tapID = tapID
        self.tappingPID = tappingPID
        self.targetPID = targetPID
        self.eventsOfInterest = eventsOfInterest
        self.isEnabled = isEnabled
        self.mode = mode
        self.location = location
    }

    /// C yapısından eşleme; canlı API çağrılmadan sentetik yapılarla sınanabilir.
    public init(_ raw: CGEventTapInformation) {
        self.init(
            tapID: raw.eventTapID,
            tappingPID: raw.tappingProcess,
            targetPID: raw.processBeingTapped,
            eventsOfInterest: raw.eventsOfInterest,
            isEnabled: raw.enabled,
            // Ham değer üzerinden eşlenir; böylece çerçevenin ileride ekleyeceği değerler çökmeye yol açmaz.
            mode: EventTapMode(rawOptions: raw.options.rawValue),
            location: EventTapLocation(rawLocation: raw.tapPoint.rawValue)
        )
    }
}

/// `CGGetEventTapList` ile kurulu Quartz olay dinleyicilerini salt-okunur listeler.
/// Yeni dinleyici kurmaz, hiçbir süreci etkilemez ve izin istemi tetiklemez.
public enum EventTapList {
    public enum ReadResult: Sendable, Equatable {
        case taps([EventTapInfo])
        /// Pencere sunucusuna ulaşılamadı (ör. grafik oturumu olmayan ortam); ham `CGError` kodunu taşır.
        case unavailable(cgError: Int32)
    }

    /// keyDown, keyUp ve flagsChanged olaylarının birleşik maskesi.
    public static let keyboardEventMask: UInt64 =
        eventMaskBit(.keyDown) | eventMaskBit(.keyUp) | eventMaskBit(.flagsChanged)

    static func eventMaskBit(_ type: CGEventType) -> UInt64 {
        UInt64(1) << UInt64(type.rawValue)
    }

    /// Maske klavye olaylarından (keyDown / keyUp / flagsChanged) en az birini kapsıyorsa `true` döner.
    public static func coversKeyboardEvents(_ mask: UInt64) -> Bool {
        mask & keyboardEventMask != 0
    }

    /// Canlı dinleyici listesini okur; hata durumunda çökmek yerine `.unavailable` döner.
    public static func read() -> ReadResult {
        var count: UInt32 = 0
        let countError = CGGetEventTapList(0, nil, &count)
        guard countError == .success else { return .unavailable(cgError: countError.rawValue) }
        guard count > 0 else { return .taps([]) }

        // İki çağrı arasında yeni dinleyici kurulabilir; küçük bir pay bırakılır.
        let capacity = Int(count) + 16
        var raw = [CGEventTapInformation](repeating: CGEventTapInformation(), count: capacity)
        let listError = raw.withUnsafeMutableBufferPointer { buffer in
            CGGetEventTapList(UInt32(capacity), buffer.baseAddress, &count)
        }
        guard listError == .success else { return .unavailable(cgError: listError.rawValue) }
        return .taps(raw.prefix(min(capacity, Int(count))).map { EventTapInfo($0) })
    }
}
