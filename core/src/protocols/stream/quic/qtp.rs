use num_enum::TryFromPrimitive;
use serde::{Serialize, Deserialize};
use crate::protocols::stream::quic::{QuicError, QuicPacket};
use std::cmp::Ordering;

// Helper function to decode variable-length integers as defined in RFC 9000 Section 16
// https://www.rfc-editor.org/rfc/rfc9000#name-variable-length-integer-enc
fn var_int(i: &[u8]) -> Result<(u64, &[u8]), QuicError> {
    let mut v: u64 = QuicPacket::access_data(i, 0, 1)?[0] as u64;
    let prefix = v >> 6;
    let length = 1 << prefix;
    v &= 0x3f;
    for &j in i.iter().take(length).skip(1) {
        v = (v << 8) | j as u64;
    }
    let result = QuicPacket::access_data(i, length, i.len())?;
    Ok((v, result))
}

// Check if a transport parameter ID is a reserved (GREASEd) value.
// Defined by RFC 9000 Secion 18.1: https://www.rfc-editor.org/rfc/rfc9000#section-18.1
pub fn is_reserved(parameter_id: u64) -> bool {
    if parameter_id >= 27 {
        return (parameter_id - 27) % 31 == 0;
    }
    false
}

// Original Transport Parameter IDs as defined by RFC 9000 Section 18.2: // https://www.rfc-editor.org/rfc/rfc9000#section-18.2
// This could be expanded to include implementation specific parameters or future extensions.
#[derive(Clone, Debug, Serialize, TryFromPrimitive)]
#[repr(u64)]
pub enum TransportParameterId {
    OriginalDestinationConnectionId = 0x0000,
    MaxIdleTimeout = 0x0001,
    StatelessResetToken = 0x0002,
    MaxUdpPayloadSize = 0x0003,
    InitialMaxData = 0x0004,
    InitialMaxStreamDataBidiLocal = 0x0005,
    InitialMaxStreamDataBidiRemote = 0x0006,
    InitialMaxStreamDataUni = 0x0007,
    InitialMaxStreamsBidi = 0x0008,
    InitialMaxStreamsUni = 0x0009,
    AckDelayExponent = 0x000A,
    MaxAckDelay = 0x000B,
    DisableActiveMigration = 0x000C,
    PreferredAddress = 0x000D,
    ActiveConnectionIdLimit = 0x000E,
    InitialSourceConnectionId = 0x000F,
    RetrySourceConnectionId = 0x0010,
    VersionInformation = 0x0011,
    ParameterGrease = 0x001B,
    MaxDatagramFrameSize = 0x0020,
    GreaseQuicBit = 0x2AB2,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum TransportParameter {
    OriginalDestinationConnectionId(Vec<u8>),
    MaxIdleTimeout {
        value: Vec<u8>,
        max_idle_timeout: u64,
    },
    StatelessResetToken([u8; 16]),
    MaxUdpPayloadSize {
        value: Vec<u8>,
        max_udp_payload_size: u64,
    },
    InitialMaxData {
        value: Vec<u8>,
        initial_max_data: u64,
    },
    InitialMaxStreamDataBidiLocal {
        value: Vec<u8>,
        initial_max_stream_data_bidi_local: u64,
    },
    InitialMaxStreamDataBidiRemote {
        value: Vec<u8>,
        initial_max_stream_data_bidi_remote: u64,
    },
    InitialMaxStreamDataUni {
        value: Vec<u8>,
        initial_max_stream_data_uni: u64,
    },
    InitialMaxStreamsBidi {
        value: Vec<u8>,
        initial_max_streams_bidi: u64,
    },
    InitialMaxStreamsUni {
        value: Vec<u8>,
        initial_max_streams_uni: u64,
    },
    AckDelayExponent {
        value: Vec<u8>,
        ack_delay_exponent: u64,
    },
    MaxAckDelay {
        value: Vec<u8>,
        max_ack_delay: u64,
    },
    DisableActiveMigration,
    PreferredAddress {
        ipv4_address: u32,
        ipv4_port: u16,
        ipv6_address: [u8; 16],
        ipv6_port: u16,
        connection_id: Vec<u8>,
        stateless_reset_token: [u8; 16],
    },
    ActiveConnectionIdLimit {
        value: Vec<u8>,
        active_connection_id_limit: u64,
    },
    InitialSourceConnectionId(Vec<u8>),
    RetrySourceConnectionId(Vec<u8>),
    VersionInformation {
        chosen_version: u32,
        supported_versions: Vec<u32>,
    },
    ParameterGrease {
        id: u64,
        value: Vec<u8>,
    },
    MaxDatagramFrameSize {
        value: Vec<u8>,
        max_datagram_frame_size: u64,
    },
    GreaseQuicBit,
    Unknown {
        id: u64,
        value: Vec<u8>,
    },
}

impl TransportParameter {
    // Returns the ID of the transport parameter as defined by RFC 9000 Section 18.2
    pub fn get_id(&self) -> u64 {
        match self {
            TransportParameter::OriginalDestinationConnectionId { .. } => {
                TransportParameterId::OriginalDestinationConnectionId as u64
            }
            TransportParameter::MaxIdleTimeout { .. } => {
                TransportParameterId::MaxIdleTimeout as u64
            }
            TransportParameter::StatelessResetToken { .. } => {
                TransportParameterId::StatelessResetToken as u64
            }
            TransportParameter::MaxUdpPayloadSize { .. } => {
                TransportParameterId::MaxUdpPayloadSize as u64
            }
            TransportParameter::InitialMaxData { .. } => {
                TransportParameterId::InitialMaxData as u64
            }
            TransportParameter::InitialMaxStreamDataBidiLocal { .. } => {
                TransportParameterId::InitialMaxStreamDataBidiLocal as u64
            }
            TransportParameter::InitialMaxStreamDataBidiRemote { .. } => {
                TransportParameterId::InitialMaxStreamDataBidiRemote as u64
            }
            TransportParameter::InitialMaxStreamDataUni { .. } => {
                TransportParameterId::InitialMaxStreamDataUni as u64
            }
            TransportParameter::InitialMaxStreamsBidi { .. } => {
                TransportParameterId::InitialMaxStreamsBidi as u64
            }
            TransportParameter::InitialMaxStreamsUni { .. } => {
                TransportParameterId::InitialMaxStreamsUni as u64
            }
            TransportParameter::AckDelayExponent { .. } => {
                TransportParameterId::AckDelayExponent as u64
            }
            TransportParameter::MaxAckDelay { .. } => TransportParameterId::MaxAckDelay as u64,
            TransportParameter::DisableActiveMigration => {
                TransportParameterId::DisableActiveMigration as u64
            }
            TransportParameter::PreferredAddress { .. } => {
                TransportParameterId::PreferredAddress as u64
            }
            TransportParameter::ActiveConnectionIdLimit { .. } => {
                TransportParameterId::ActiveConnectionIdLimit as u64
            }
            TransportParameter::InitialSourceConnectionId { .. } => {
                TransportParameterId::InitialSourceConnectionId as u64
            }
            TransportParameter::RetrySourceConnectionId { .. } => {
                TransportParameterId::RetrySourceConnectionId as u64
            }
            TransportParameter::VersionInformation { .. } => {
                TransportParameterId::VersionInformation as u64
            }
            TransportParameter::MaxDatagramFrameSize { .. } => {
                TransportParameterId::MaxDatagramFrameSize as u64
            }
            TransportParameter::GreaseQuicBit => TransportParameterId::GreaseQuicBit as u64,
            TransportParameter::ParameterGrease { .. } => {
                TransportParameterId::ParameterGrease as u64
            }
            TransportParameter::Unknown { id, .. } => *id,
        }
    }
}

impl PartialEq for TransportParameter {
    fn eq(&self, other: &Self) -> bool {
        self.get_id() == other.get_id()
    }
}

impl Eq for TransportParameter {}

impl PartialOrd for TransportParameter {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.get_id().cmp(&other.get_id()))
    }
}

impl Ord for TransportParameter {
    fn cmp(&self, other: &Self) -> Ordering {
        self.get_id().cmp(&other.get_id())
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct QuicTransportParameters {
    pub parameters: Vec<TransportParameter>,
}

impl QuicTransportParameters {
    pub fn new(data: Vec<u8>) -> Result<Self, QuicError> {
        let mut parameters = Vec::new();
        let mut data = data.as_slice();
        while !data.is_empty() {
            let (parameter_id, parameter_value, rest) = Self::parse_parameter(data)?;

            let parameter = if is_reserved(parameter_id) {
                TransportParameter::ParameterGrease {
                    id: parameter_id,
                    value: parameter_value.to_vec(),
                }
            } else {
                match TransportParameterId::try_from(parameter_id) {
                    Ok(TransportParameterId::OriginalDestinationConnectionId) => {
                        TransportParameter::OriginalDestinationConnectionId(
                            parameter_value.to_vec(),
                        )
                    }
                    Ok(TransportParameterId::MaxIdleTimeout) => {
                        TransportParameter::MaxIdleTimeout {
                            value: parameter_value.to_vec(),
                            max_idle_timeout: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::StatelessResetToken) => {
                        TransportParameter::StatelessResetToken(
                            parameter_value
                                .try_into()
                                .map_err(|_| QuicError::QTPParseError)?,
                        )
                    }
                    Ok(TransportParameterId::MaxUdpPayloadSize) => {
                        TransportParameter::MaxUdpPayloadSize {
                            value: parameter_value.to_vec(),
                            max_udp_payload_size: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::InitialMaxData) => {
                        TransportParameter::InitialMaxData {
                            value: parameter_value.to_vec(),
                            initial_max_data: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::InitialMaxStreamDataBidiLocal) => {
                        TransportParameter::InitialMaxStreamDataBidiLocal {
                            value: parameter_value.to_vec(),
                            initial_max_stream_data_bidi_local: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::InitialMaxStreamDataBidiRemote) => {
                        TransportParameter::InitialMaxStreamDataBidiRemote {
                            value: parameter_value.to_vec(),
                            initial_max_stream_data_bidi_remote: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::InitialMaxStreamDataUni) => {
                        TransportParameter::InitialMaxStreamDataUni {
                            value: parameter_value.to_vec(),
                            initial_max_stream_data_uni: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::InitialMaxStreamsBidi) => {
                        TransportParameter::InitialMaxStreamsBidi {
                            value: parameter_value.to_vec(),
                            initial_max_streams_bidi: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::InitialMaxStreamsUni) => {
                        TransportParameter::InitialMaxStreamsUni {
                            value: parameter_value.to_vec(),
                            initial_max_streams_uni: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::AckDelayExponent) => {
                        TransportParameter::AckDelayExponent {
                            value: parameter_value.to_vec(),
                            ack_delay_exponent: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::MaxAckDelay) => TransportParameter::MaxAckDelay {
                        value: parameter_value.to_vec(),
                        max_ack_delay: var_int(parameter_value)?.0,
                    },
                    Ok(TransportParameterId::DisableActiveMigration) => {
                        TransportParameter::DisableActiveMigration
                    }
                    Ok(TransportParameterId::PreferredAddress) => {
                        Self::preferred_address(parameter_value)?
                    }
                    Ok(TransportParameterId::ActiveConnectionIdLimit) => {
                        TransportParameter::ActiveConnectionIdLimit {
                            value: parameter_value.to_vec(),
                            active_connection_id_limit: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::InitialSourceConnectionId) => {
                        TransportParameter::InitialSourceConnectionId(parameter_value.to_vec())
                    }
                    Ok(TransportParameterId::RetrySourceConnectionId) => {
                        TransportParameter::RetrySourceConnectionId(parameter_value.to_vec())
                    }
                    Ok(TransportParameterId::VersionInformation) => {
                        // A chosen version and any number of available
                        // versions, 4 bytes each (RFC 9368 §3)
                        if parameter_value.is_empty() || parameter_value.len() % 4 != 0 {
                            return Err(QuicError::QTPParseError);
                        }
                        let versions = parameter_value
                            .chunks_exact(4)
                            .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
                            .collect::<Vec<u32>>();
                        TransportParameter::VersionInformation {
                            chosen_version: versions[0],
                            supported_versions: versions[1..].to_vec(),
                        }
                    }
                    Ok(TransportParameterId::MaxDatagramFrameSize) => {
                        TransportParameter::MaxDatagramFrameSize {
                            value: parameter_value.to_vec(),
                            max_datagram_frame_size: var_int(parameter_value)?.0,
                        }
                    }
                    Ok(TransportParameterId::GreaseQuicBit) => TransportParameter::GreaseQuicBit,
                    Ok(TransportParameterId::ParameterGrease) => {
                        TransportParameter::ParameterGrease {
                            id: parameter_id,
                            value: parameter_value.to_vec(),
                        }
                    }
                    Err(err) => {
                        log::warn!("Failed to parse transport parameter: {:?}", err);
                        TransportParameter::Unknown {
                            id: parameter_id,
                            value: parameter_value.to_vec(),
                        }
                    }
                }
            };
            parameters.push(parameter);
            data = rest;
        }
        Ok(QuicTransportParameters { parameters })
    }

    // Parses the parameter ID, parameter length, and parameter value(s) from the given data slice.
    // The parameters come straight off the wire, so a length running past the
    // end of the data is an error (this is called on DPDK's RX cores, where a
    // panic aborts the process).
    fn parse_parameter(data: &[u8]) -> Result<(u64, &[u8], &[u8]), QuicError> {
        let (parameter_id, data) = var_int(data)?;
        let (parameter_len, data) = var_int(data)?;
        let parameter_len = match usize::try_from(parameter_len) {
            Ok(len) if len <= data.len() => len,
            _ => return Err(QuicError::QTPParseError),
        };
        let (parameter_value, rest) = data.split_at(parameter_len);
        Ok((parameter_id, parameter_value, rest))
    }

    // Parses a preferred_address value (RFC 9000 §18.2): IPv4 address and
    // port, IPv6 address and port, a connection ID with its 1-byte length, and
    // a 16-byte stateless reset token.
    fn preferred_address(value: &[u8]) -> Result<TransportParameter, QuicError> {
        const FIXED: usize = 4 + 2 + 16 + 2 + 1;
        let connection_id_len = match value.get(FIXED - 1) {
            Some(&len) => len as usize,
            None => return Err(QuicError::QTPParseError),
        };
        if value.len() != FIXED + connection_id_len + 16 {
            return Err(QuicError::QTPParseError);
        }
        let token_start = FIXED + connection_id_len;
        Ok(TransportParameter::PreferredAddress {
            ipv4_address: u32::from_be_bytes([value[0], value[1], value[2], value[3]]),
            ipv4_port: u16::from_be_bytes([value[4], value[5]]),
            ipv6_address: value[6..22]
                .try_into()
                .map_err(|_| QuicError::QTPParseError)?,
            ipv6_port: u16::from_be_bytes([value[22], value[23]]),
            connection_id: value[FIXED..token_start].to_vec(),
            stateless_reset_token: value[token_start..]
                .try_into()
                .map_err(|_| QuicError::QTPParseError)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: &[u8]) -> Result<QuicTransportParameters, QuicError> {
        QuicTransportParameters::new(data.to_vec())
    }

    fn rejected(data: &[u8]) -> bool {
        matches!(parse(data), Err(QuicError::QTPParseError))
    }

    #[test]
    fn well_formed_parameters_parse() {
        // max_idle_timeout = 100, initial_source_connection_id = aabb, a GREASE
        // parameter (27) with no value, and version_information choosing v1
        // with v1 and v2 available
        let data = [
            0x01, 0x02, 0x40, 0x64, //
            0x0f, 0x02, 0xaa, 0xbb, //
            0x1b, 0x00, //
            0x11, 0x0c, 0, 0, 0, 1, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf,
        ];
        let parameters = parse(&data).unwrap().parameters;
        assert_eq!(parameters.len(), 4);
        assert!(matches!(
            parameters[0],
            TransportParameter::MaxIdleTimeout {
                max_idle_timeout: 100,
                ..
            }
        ));
        assert!(matches!(
            &parameters[1],
            TransportParameter::InitialSourceConnectionId(id) if id == &[0xaa, 0xbb]
        ));
        assert!(matches!(
            parameters[2],
            TransportParameter::ParameterGrease { id: 27, .. }
        ));
        assert!(matches!(
            &parameters[3],
            TransportParameter::VersionInformation { chosen_version: 1, supported_versions }
                if supported_versions == &[1, 0x6b3343cf]
        ));
    }

    #[test]
    fn a_length_past_the_end_is_an_error() {
        // The value claims 8 bytes but 2 follow: this used to panic
        assert!(rejected(&[0x01, 0x08, 0x40, 0x64]));
        // The same after a good parameter, and with a length beyond any buffer
        assert!(rejected(&[0x0f, 0x01, 0xaa, 0x01, 0x80, 0x10, 0x00, 0x00]));
        assert!(rejected(&[
            0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xaa
        ]));
        // A truncated ID or length is an error too
        assert!(parse(&[0x40]).is_err());
        assert!(parse(&[0x01]).is_err());
    }

    #[test]
    fn stateless_reset_token_needs_16_bytes() {
        let mut data = vec![0x02, 0x10];
        data.extend(1..=16u8);
        assert!(matches!(
            parse(&data).unwrap().parameters[0],
            TransportParameter::StatelessResetToken(token) if token[15] == 16
        ));
        assert!(rejected(&[0x02, 0x03, 1, 2, 3]));
    }

    #[test]
    fn version_information_needs_whole_versions() {
        assert!(rejected(&[0x11, 0x00]));
        assert!(rejected(&[0x11, 0x02, 0, 0]));
        assert!(rejected(&[0x11, 0x06, 0, 0, 0, 1, 0, 0]));
        assert!(matches!(
            parse(&[0x11, 0x04, 0, 0, 0, 1]).unwrap().parameters[0],
            TransportParameter::VersionInformation { chosen_version: 1, ref supported_versions }
                if supported_versions.is_empty()
        ));
    }

    #[test]
    fn preferred_address_parses() {
        let mut value = vec![192, 0, 2, 1, 0x01, 0xbb];
        value.extend([0x20, 0x01, 0x0d, 0xb8]);
        value.extend([0; 11]);
        value.push(1);
        value.extend([0x01, 0xbb, 3, 0xc1, 0xc2, 0xc3]);
        value.extend([0x77; 16]);
        let mut data = vec![0x0d, value.len() as u8];
        data.extend(&value);
        match &parse(&data).unwrap().parameters[0] {
            TransportParameter::PreferredAddress {
                ipv4_address,
                ipv4_port,
                ipv6_address,
                ipv6_port,
                connection_id,
                stateless_reset_token,
            } => {
                assert_eq!(*ipv4_address, 0xc0000201);
                assert_eq!(*ipv4_port, 443);
                assert_eq!(ipv6_address[..4], [0x20, 0x01, 0x0d, 0xb8]);
                assert_eq!(ipv6_address[15], 1);
                assert_eq!(*ipv6_port, 443);
                assert_eq!(connection_id, &[0xc1, 0xc2, 0xc3]);
                assert_eq!(stateless_reset_token, &[0x77; 16]);
            }
            p => panic!("not a preferred address: {:?}", p),
        }
        // A connection ID longer than what follows, or a short token
        let mut long_cid = data.clone();
        long_cid[2 + 24] = 30;
        assert!(rejected(&long_cid));
        let short = [
            &[0x0d, (value.len() - 1) as u8][..],
            &value[..value.len() - 1],
        ]
        .concat();
        assert!(rejected(&short));
        assert!(rejected(&[0x0d, 0x03, 1, 2, 3]));
    }
}
