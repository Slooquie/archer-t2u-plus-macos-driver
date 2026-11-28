// Full chip initialisation after power on and firmware: MAC, DMA, baseband, RF, RX filter.
// Ported from FreeBSD rtwn_init() and the RTL8821AU / RTL8812A / RTL8192C helpers it calls.
import Foundation

/// Board configuration read from the EFUSE; selects which conditional init tables apply.
public struct BoardConfig {
    public var extPA2G = false, extLNA2G = false, extPA5G = false, extLNA5G = false, btCoex = false
    public var crystalCap: UInt8 = 0x20
    public var txBBSwing5G: UInt8 = 0, txBBSwing2G: UInt8 = 0
    public var macAddress: [UInt8] = [0, 0, 0, 0, 0, 0]
    var txPower = TxPowerCal()

    /// r21a_check_condition.
    func matches(_ cond: [UInt8]) -> Bool {
        if cond.first == 0 { return true }
        var mask: UInt8 = 0
        if extPA5G { mask |= 0x01 }      // R21A_COND_EXT_PA_5G
        if extLNA5G { mask |= 0x02 }     // R21A_COND_EXT_LNA_5G
        if btCoex { mask |= 0x08 }       // R21A_COND_BT
        if !extPA2G && !extLNA2G && !extPA5G && !extLNA5G && !btCoex { mask = 0x04 }  // R21A_COND_BOARD_DEF
        if mask == 0 { return false }
        return cond.prefix(while: { $0 != 0 }).contains(mask)
    }

    func select(_ chain: [TableAlt]) -> TableAlt {
        guard let alt = chain.first(where: { matches($0.conds) }) else { fatalError("no matching init table variant") }
        return alt
    }
}

extension RTL8821AU {
    // MARK: Constants for this chip variant (RTL8821AU, USB 2.0, 4 bulk OUT endpoints)

    enum Layout {
        static let txPageCount: UInt32 = 243           // R21A_TX_PAGE_COUNT
        static let pubQPages: UInt32 = 219             // R12A_PUBQ_NPAGES
        static let pktbufCount: UInt32 = 255           // R12A_TXPKTBUF_COUNT
        static let bcnq0Boundary: UInt32 = 252         // R21A_BCNQ0_BOUNDARY
        static let rxDMASize: UInt32 = 0x3e80          // R12A_RX_DMA_BUFFER_SIZE
        static let txAggDescNum: UInt32 = 6
        static let qmap3EP: UInt32 = 0xf5b0            // R92C_TRXDMA_CTRL_QMAP_3EP (3 or 4 bulk OUT)
        static let rxDrvInfoSize: UInt32 = 4           // RTWN_PHY_STATUS_SIZE / 8
    }

    // MARK: Wide register helpers

    func rd4(_ a: UInt32) throws -> UInt32 { try read32(a) }
    func wr4(_ a: UInt32, _ v: UInt32) throws { try write32(a, v) }

    // MARK: RF access (three-wire interface through the baseband)

    /// r12a_rf_write.
    public func rfWrite(chain: UInt32 = 0, reg: UInt32, value: UInt32) throws {
        try write32(C.R12A_LSSI_PARAM(chain),
                    ((reg << C.R88E_LSSI_PARAM_ADDR_S) & C.R88E_LSSI_PARAM_ADDR_M)
                    | (value & C.R92C_LSSI_PARAM_DATA_M))
    }

    /// r12a_c_cut_rf_read.
    public func rfRead(chain: UInt32 = 0, reg: UInt32) throws -> UInt32 {
        let pi = try read32(C.R12A_HSSI_PARAM1(chain)) & C.R12A_HSSI_PARAM1_PI != 0
        try setBits32(C.R12A_HSSI_PARAM2, clear: C.R12A_HSSI_PARAM2_READ_ADDR_MASK, set: reg)
        delay(us: 20)
        let v = try read32(pi ? C.R12A_HSPI_READBACK(chain) : C.R12A_LSSI_READBACK(chain))
        return v & C.R92C_LSSI_READBACK_DATA_M
    }

    func rfSetBits(chain: UInt32 = 0, reg: UInt32, clear: UInt32, set: UInt32) throws {
        let v = try rfRead(chain: chain, reg: reg)
        try rfWrite(chain: chain, reg: reg, value: (v & ~clear) | set)
    }

    // MARK: Init steps

    /// rtwn_mac_init.
    func initMAC() throws {
        for e in Tables.mac { try write8(UInt32(e.reg), e.val) }
    }

    /// r92c_llt_write.
    func lltWrite(_ addr: UInt32, _ data: UInt32) throws {
        try write32(C.R92C_LLT_INIT, (C.R92C_LLT_INIT_OP_WRITE << C.R92C_LLT_INIT_OP_S)
                    | (addr << C.R92C_LLT_INIT_ADDR_S) | (data << C.R92C_LLT_INIT_DATA_S))
        for _ in 0..<20 {
            let op = (try read32(C.R92C_LLT_INIT) & C.R92C_LLT_INIT_OP_M) >> C.R92C_LLT_INIT_OP_S
            if op == C.R92C_LLT_INIT_OP_NO_ACTIVE { return }
            delay(us: 10)
        }
        throw ChipError.timeout("LLT write \(addr)")
    }

    /// r92c_llt_init.
    func initLLT() throws {
        var i: UInt32 = 0
        while i < Layout.txPageCount { try lltWrite(i, i + 1); i += 1 }
        try lltWrite(i, 0xff)                      // end of list
        i += 1
        while i < Layout.pktbufCount - 1 { try lltWrite(i, i + 1); i += 1 }
        try lltWrite(i, Layout.txPageCount + 1)    // ring buffer wraps
    }

    /// rtwn_dma_init for 4 bulk OUT endpoints.
    func initDMA() throws {
        try initLLT()
        // 3 queues share the pages that are not public: (243 - 219) / 3 = 8 each.
        let perQueue = (Layout.txPageCount - Layout.pubQPages) / 3
        let nrem = (Layout.txPageCount - Layout.pubQPages) % 3
        let hq = perQueue + nrem, nq = perQueue, lq = perQueue
        try write8(C.R92C_RQPN_NPQ, UInt8(nq))
        try write32(C.R92C_RQPN, (Layout.pubQPages << C.R92C_RQPN_PUBQ_S) | (hq << C.R92C_RQPN_HPQ_S)
                    | (lq << C.R92C_RQPN_LPQ_S) | C.R92C_RQPN_LD)
        let txBoundary = UInt8(Layout.txPageCount + 1)
        try write8(C.R92C_TXPKTBUF_BCNQ_BDNY, txBoundary)
        try write8(C.R92C_TXPKTBUF_MGQ_BDNY, txBoundary)
        try write8(C.R92C_TXPKTBUF_WMAC_LBK_BF_HD, txBoundary)
        try write8(C.R92C_TRXFF_BNDY, txBoundary)
        try write8(C.R92C_TDECTRL + 1, txBoundary)
        // r21a_init_bcnq1_boundary
        try write8(C.R88E_TXPKTBUF_BCNQ1_BDNY, UInt8(Layout.bcnq0Boundary))
        try write8(C.R21A_DWBCN1_CTRL + 1, UInt8(Layout.bcnq0Boundary))
        try setBits8Shift(C.R21A_DWBCN1_CTRL, clear: 0, set: C.R21A_DWBCN1_CTRL_SEL_EN, shift: 2)
        // Queue to USB pipe mapping.
        try setBits16(C.R92C_TRXDMA_CTRL, clear: C.R92C_TRXDMA_CTRL_QMAP_M, set: Layout.qmap3EP)
        // Rx boundary. (Page size registers are not touched on the 8821AU.)
        try write16(C.R92C_TRXFF_BNDY + 2, UInt16(Layout.rxDMASize - 1))
    }

    /// r12a_init_bb + r21a_crystalcap_write.
    func initBB(_ board: BoardConfig) throws {
        try setBits8(C.R92C_SYS_FUNC_EN, clear: 0, set: UInt8(C.R92C_SYS_FUNC_EN_USBA))
        try setBits8(C.R92C_SYS_FUNC_EN, clear: 0, set: UInt8(C.R92C_SYS_FUNC_EN_BBRSTB | C.R92C_SYS_FUNC_EN_BB_GLB_RST))
        let rfOn = UInt8(C.R92C_RF_CTRL_EN | C.R92C_RF_CTRL_RSTB | C.R92C_RF_CTRL_SDMRSTB)
        try write8(C.R92C_RF_CTRL, rfOn)           // path A RF power on
        try write8(C.R12A_RF_B_CTRL, rfOn)         // path B RF power on

        for chain in Tables.bb {
            let alt = board.select(chain)
            for (r, v) in zip(alt.regs, alt.vals) { try write32(UInt32(r), v); delay(us: 1) }
        }
        for chain in Tables.agc {
            let alt = board.select(chain)
            for v in alt.vals { try write32(0x81c, v); delay(us: 1) }
        }
        // One RX chain.
        try write32(C.R12A_INITIAL_GAIN(0), 0x22); delay(us: 1)
        try write32(C.R12A_INITIAL_GAIN(0), 0x20); delay(us: 1)

        // Crystal capacitor trim.
        let cap = UInt32(board.crystalCap & 0x3f)
        var phy = try read32(C.R92C_MAC_PHY_CTRL)
        phy = (phy & ~C.R21A_MAC_PHY_CRYSTALCAP_M) | (((cap | (cap << 6)) << C.R21A_MAC_PHY_CRYSTALCAP_S) & C.R21A_MAC_PHY_CRYSTALCAP_M)
        try write32(C.R92C_MAC_PHY_CTRL, phy)
    }

    /// r12a_init_rf / r92c_init_rf_chain for chain 0.
    func initRF(_ board: BoardConfig) throws {
        for chain in Tables.rf {
            let alt = board.select(chain)
            for (r, v) in zip(alt.regs, alt.vals) {
                if r > 0xf8 { delay(us: v); continue }      // fake register: delay of `v` microseconds
                try rfWrite(chain: 0, reg: UInt32(r), value: v)
                delay(us: 1)
            }
        }
    }

    /// RCR value used while listening to everything (no BSSID filter), see rtwn_rxfilter_init.
    var listenRCR: UInt32 {
        // DIS_CHK_14 | VHT_ACK | TCP_OFFLD_EN (8821A defaults) + AM | AB | APM | HTC_LOC_CTRL | APP_PHYSTS | APP_ICV | APP_MIC | APPFCS
        C.R12A_RCR_DIS_CHK_14 | C.R12A_RCR_VHT_ACK | C.R12A_RCR_TCP_OFFLD_EN
            | C.R92C_RCR_AM | C.R92C_RCR_AB | C.R92C_RCR_APM | C.R92C_RCR_HTC_LOC_CTRL
            | C.R92C_RCR_APP_PHYSTS | C.R92C_RCR_APP_ICV | C.R92C_RCR_APP_MIC | C.R92C_RCR_APPFCS
    }

    /// Full bring-up: power on, firmware, MAC/DMA/BB/RF, ready to be put on a channel.
    /// Returns the parsed board configuration.
    @discardableResult
    public func initialize(firmware: [UInt8]) throws -> BoardConfig {
        try powerOn()
        let rom = try readROM()
        var board = BoardConfig()
        board.extPA2G = rom.extPA2G; board.extLNA2G = rom.extLNA2G
        board.extPA5G = rom.extPA5G; board.extLNA5G = rom.extLNA5G
        board.btCoex = try read32(Reg.multiFuncCtrl) & EFuseConst.multiBtFuncEn != 0
        board.crystalCap = rom.crystalCapValue
        board.txBBSwing5G = rom.raw[199]; board.txBBSwing2G = rom.raw[198]
        board.macAddress = rom.macAddress
        board.txPower = TxPowerCal(rom: rom.raw)
        log("board: extPA5G=\(board.extPA5G) extLNA5G=\(board.extLNA5G) btCoex=\(board.btCoex) crystal=0x\(String(board.crystalCap, radix: 16)) mac=\(rom.macAddressString)")
        self.board = board

        try loadFirmware(firmware)
        try initMAC()
        try initDMA()
        // Drop incorrect TX (USB), RX info size, interrupts off.
        try setBits8Shift(C.R92C_TXDMA_OFFSET_CHK, clear: 0, set: C.R92C_TXDMA_OFFSET_DROP_DATA_EN, shift: 1)
        try write8(C.R92C_RX_DRVINFO_SZ, UInt8(Layout.rxDrvInfoSize))
        try write32(C.R88E_HIMR, 0)
        try write32(C.R88E_HIMRE, 0)
        // Network type: no link. MAC address.
        try setBits8(C.R92C_MSR, clear: UInt8(C.R92C_MSR_MASK), set: UInt8(C.R92C_MSR_NOLINK))
        try write32(C.R92C_MACID(0), UInt32(board.macAddress[0]) | UInt32(board.macAddress[1]) << 8
                    | UInt32(board.macAddress[2]) << 16 | UInt32(board.macAddress[3]) << 24)
        try write16(C.R92C_MACID(0) + 4, UInt16(board.macAddress[4]) | UInt16(board.macAddress[5]) << 8)
        // RX filter: accept all management frames from any BSSID, reject control and data for now.
        try write32(C.R92C_MAR, 0)
        try write32(C.R92C_MAR + 4, 0)
        try write16(C.R92C_RXFLTMAP1, 0x0000)
        try write16(C.R92C_RXFLTMAP2, 0x0000)
        try write16(C.R92C_RXFLTMAP0, 0xffff)
        rcr = listenRCR
        try write32(C.R92C_RCR, rcr)
        // Retry limits, EDCA, ACK timeout.
        try write16(C.R92C_RL, UInt16((0x30 << 8) | 0x30))
        try write16(C.R92C_SPEC_SIFS, 0x100a); try write16(C.R92C_MAC_SPEC_SIFS, 0x100a)
        try write16(C.R92C_SIFS_CCK, 0x100a); try write16(C.R92C_SIFS_OFDM, 0x100a)
        try write32(C.R92C_EDCA_BE_PARAM, 0x005ea42b); try write32(C.R92C_EDCA_BK_PARAM, 0x0000a44f)
        try write32(C.R92C_EDCA_VI_PARAM, 0x005ea324); try write32(C.R92C_EDCA_VO_PARAM, 0x002fa226)
        try write8(C.R92C_USTIME_TSF, 0x50); try write8(C.R92C_USTIME_EDCA, 0x50)       // 80 MHz clock
        try setBits8(C.R92C_FWHW_TXQ_CTRL, clear: 0, set: UInt8(C.R92C_FWHW_TXQ_CTRL_AMPDU_RTY_NEW))
        try write8(C.R92C_ACKTO, 0x80)
        // TX / RX aggregation.
        var tdec = try read32(C.R92C_TDECTRL)
        tdec = (tdec & ~C.R92C_TDECTRL_BLK_DESC_NUM_M) | (Layout.txAggDescNum << C.R92C_TDECTRL_BLK_DESC_NUM_S)
        try write32(C.R92C_TDECTRL, tdec)
        try write8(C.R21A_DWBCN1_CTRL, UInt8(Layout.txAggDescNum << 1))
        try write16(C.R92C_RXDMA_AGG_PG_TH, 0x05 | (0x20 << 8))        // ac_usb_dma_size | (ac_usb_dma_time << 8)
        try setBits8(C.R92C_TRXDMA_CTRL, clear: 0, set: UInt8(C.R92C_TRXDMA_CTRL_RXDMA_AGG_EN))
        // Beacon registers.
        try write8(C.R92C_BCN_CTRL(0), UInt8(C.R92C_BCN_CTRL_DIS_TSF_UDT0))
        try write8(C.R92C_BCN_CTRL(1), UInt8(C.R92C_BCN_CTRL_DIS_TSF_UDT0))
        try write16(C.R92C_TBTT_PROHIBIT, 0x6404); try write8(C.R92C_DRVERLYINT, 0x05)
        try write8(C.R92C_BCNDMATIM, 0x02); try write16(C.R92C_BCNTCFG, 0x660f)
        try initAMPDU()
        // Enable MAC TX/RX.
        try setBits8(C.R92C_CR, clear: 0, set: UInt8(C.R92C_CR_MACTXEN | C.R92C_CR_MACRXEN))
        try initBB(board)
        try initRF(board)
        // Key table, security off (software crypto), antenna select, misc.
        try write32(C.R92C_CAMCMD, C.R92C_CAMCMD_POLLING | C.R92C_CAMCMD_CLR)
        try write16(C.R92C_SECCFG, 0)
        try write8(C.R92C_LEDCFG2, 0x82)
        try setBits32(C.R92C_FPGA0_RFPARAM(0), clear: 0, set: 0x2000)
        try write8(C.R92C_HWSEQ_CTRL, 0x7f)
        try write32(C.R92C_BAR_MODE_CTRL, 0x0201ffff)
        try write8(C.R92C_NAV_UPPER, 0)
        try setBits8(C.R92C_GPIO_MUXCFG, clear: UInt8(truncatingIfNeeded: C.R92C_GPIO_MUXCFG_ENBT), set: 0)
        for i in 0..<UInt32(C.R92C_DARFRC_SIZE) {
            try write8(C.R92C_DARFRC + i, UInt8(i + 1)); try write8(C.R92C_RARFRC + i, UInt8(i + 1))
        }
        try postInit()
        try primeRadio()
        return board
    }

    /// r12au_init_ampdu (+ burst length, arfb).
    func initAMPDU() throws {
        try write8(0xf050, 0x01)
        try write16(C.R92C_RXDMA_STATUS, 0x7400)
        try write8(C.R92C_RXDMA_STATUS + 1, 0xf5)
        try write8(C.R12A_AMPDU_MAX_TIME, 0x5e)
        try write32(C.R12A_AMPDU_MAX_LENGTH, 0xffff | (1 << 31))
        try write8(C.R92C_USTIME_TSF, 0x50); try write8(C.R92C_USTIME_EDCA, 0x50)
        // USB 2.0 burst length 512 B (r12au_init_burstlen_usb2).
        let dmaCount = UInt8(C.R12A_DMA_MODE | ((3 << C.R12A_BURST_CNT_S) & C.R12A_BURST_CNT_M))
        if try read8(C.R92C_USB_INFO) & 0x30 == 0 {
            try setBits8(C.R12A_RXDMA_PRO, clear: UInt8(C.R12A_BURST_SZ_M),
                         set: dmaCount | UInt8((C.R12A_BURST_SZ_USB2 << C.R12A_BURST_SZ_S) & C.R12A_BURST_SZ_M))
        } else {
            try setBits8(C.R12A_RXDMA_PRO, clear: UInt8(C.R12A_BURST_SZ_M),
                         set: dmaCount | UInt8((C.R12A_BURST_SZ_USB1 << C.R12A_BURST_SZ_S) & C.R12A_BURST_SZ_M))
        }
        try setBits8(C.R12A_HT_SINGLE_AMPDU, clear: 0, set: UInt8(C.R12A_HT_SINGLE_AMPDU_PKT_ENA))
        try write8(C.R92C_RX_PKT_LIMIT, 0x18)
        try write8(C.R92C_PIFS, 0)
        try write16(C.R92C_MAX_AGGR_NUM, 0x1f1f)
        // r21a_init_ampdu_fwhw
        try write8(C.R92C_FWHW_TXQ_CTRL, UInt8(C.R92C_FWHW_TXQ_CTRL_AMPDU_RTY_NEW))
        try write32(C.R92C_FAST_EDCA_CTRL, 0x03087777)
        try setBits8(C.R92C_RSV_CTRL, clear: 0, set: 0x60)
        // ARFB tables.
        try write32(C.R12A_ARFR_5G(0), 0x00000010); try write32(C.R12A_ARFR_5G(0) + 4, 0xfffff000)
        try write32(C.R12A_ARFR_5G(1), 0x00000010); try write32(C.R12A_ARFR_5G(1) + 4, 0x003ff000)
        try write32(C.R12A_ARFR_2G(0), 0x00000015); try write32(C.R12A_ARFR_2G(0) + 4, 0x003ff000)
        try write32(C.R12A_ARFR_2G(1), 0x00000015); try write32(C.R12A_ARFR_2G(1) + 4, 0xffcff000)
    }

    /// The first channel set after a fresh init does not reliably bring up the receiver (observed on hardware:
    /// frames arrive in only some runs, and a later channel change always fixes it). Tuning a different channel
    /// first, with a short settle, makes the next real channel set take effect every time.
    func primeRadio() throws {
        for ch in [36, 1, 149, 6] {
            try setChannel(ch)
            usleep(100_000)
        }
        currentBand = nil        // the next real channel set runs the full band setup again
    }

    /// r12au_post_init.
    func postInit() throws {
        try setBits8(C.R92C_QUEUE_CTRL, clear: 0x08, set: 0)
        try write8(C.R12A_EARLY_MODE_CONTROL + 3, 0x01)
        try write8(C.R12A_SDIO_CTRL, 0)
        try write8(C.R92C_ACLK_MON, 0)
        try write8(C.R92C_USB_HRPWM, 0)
    }
}
