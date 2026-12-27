/* Copyright 2016 Google Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package gonids

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Rule describes an IDS rule.
type Rule struct {
	// Disbled identifies if the rule is disabled/commented out.
	Disabled bool
	// Action is the action the rule will take (alert, pass, drop, etc.).
	Action string
	// Protocol is the protocol the rule looks at.
	Protocol string
	// Source is the address and ports for the source of the traffic.
	Source Network
	// Destination is the address and ports for the source of the traffic.
	Destination Network
	// Bidirectional indicates the directionality of a rule (-> or <>).
	Bidirectional bool
	// Transactional indicates the rule uses the transactional direction operator (=>).
	Transactional bool
	// SID is the identifier of the rule.
	SID int
	// Revision is the revision of the rule.
	Revision int
	// Description is the msg field of the rule.
	Description string
	// Target specifies the attack target (src_ip or dest_ip).
	Target string
	// References contains references associated to the rule (e.g. CVE number).
	References []*Reference
	// Contents are all the decoded content matches.
	Tags map[string]string
	// Statements is a slice of string. These items are similar to Tags, but have no value. (e.g. 'sameip;')
	Statements []string
	// Filestore holds the filestore option, if the rule has one.
	Filestore *Filestore
	// TLSTags is a slice of TLS related matches.
	TLSTags []*TLSTag
	// AppLayerProtocols is a slice of AppLayerProtocol.
	AppLayerProtocols []*AppLayerProtocol
	// StreamMatches holds stream_size parameters.
	StreamMatches []*StreamCmp
	// Threshold holds threshold parameters.
	Threshold *Threshold
	// DetectionFilter holds detection_filter parameters.
	DetectionFilter *DetectionFilter
	// Requires holds Suricata engine/feature/keyword requirements.
	Requires *Requires
	// Metas is a slice of Metadata.
	Metas Metadatas
	// Flowbits is a slice of Flowbit.
	Flowbits []*Flowbit
	// Xbits is a slice of Xbit
	Xbits []*Xbit
	// Flowints is a slice of Flowint
	Flowints []*Flowint
	// Hostbits is a slice of Hostbit.
	Hostbits []*Hostbit
	// IPReps is a slice of IPRep.
	IPReps []*IPRep
	// Matchers are internally used to ensure relative matches are printed correctly.
	// Make this private before checkin?
	Matchers Matchers
}

type orderedMatcher interface {
	String() string
	stickyPos() stickyPos
	transforms() Transforms
}

// Matchers allows for a Stringer on []orderedMatcher.
type Matchers []orderedMatcher

// stickyPos describes a sticky buffer position, optional frame name, optional direction,
// and which back to back selection of a multi-buffer it is.
type stickyPos struct {
	pos       DataPos
	frameName string
	direction string
	instance  int
}

// String returns the rule representation of a sticky buffer selector
// (e.g. "http.uri;", "frame:dns.pdu;", "http.content_type:to_server;").
func (sp stickyPos) String() string {
	switch {
	case sp.pos == framePos && sp.frameName != "" && sp.direction != "":
		return fmt.Sprintf("frame:%s:%s;", sp.frameName, sp.direction)
	case sp.pos == framePos && sp.frameName != "":
		return fmt.Sprintf("frame:%s;", sp.frameName)
	case sp.direction != "":
		return fmt.Sprintf("%s:%s;", sp.pos, sp.direction)
	default:
		return fmt.Sprintf("%s;", sp.pos)
	}
}

// Metadata describes metadata tags in key-value struct.
type Metadata struct {
	Key   string
	Value string
}

// Flowbit describes a flowbit. A flowbit consists of an Action, and optional Value.
type Flowbit struct {
	Action string
	Value  string
}

// Flowint describes a flowint.
type Flowint struct {
	Name     string
	Modifier string
	Value    string
}

// Xbit describes an Xbit.
// TODO: Consider adding more structure to Track and Expire.
type Xbit struct {
	Action string
	Name   string
	Track  string
	// Expire should be an int, default 0 value makes stringer difficult because this is an
	// optional parameter. If we can confirm that this must be > 0 we can convert to int.
	Expire string
}

// Hostbit describes a hostbit. A hostbit consists of an Action, a Name and an optional Direction.
type Hostbit struct {
	Action    string
	Name      string
	Direction string
}

// IPRep describes an iprep option.
type IPRep struct {
	// Side is the address to check: any, src, dst or both.
	Side     string
	Category string
	// Operator is a comparison operator (e.g. >) or isset/isnotset.
	Operator string
	// Score is empty when Operator is isset or isnotset.
	Score string
}

// Filestore describes a filestore option. Suricata reads the first argument as
// the direction and the second as the scope; both are optional and are empty
// for a bare 'filestore;', which stores the matching file in the rule direction.
type Filestore struct {
	// Direction is request/to_server, response/to_client or both.
	Direction string
	// Scope is file, tx or ssn/flow. It is only set when Direction is set.
	Scope string
}

// String returns a string for a Filestore. Suricata has no syntax for a scope
// without a direction, so a Scope set on its own is dropped to keep the output
// parseable.
func (f *Filestore) String() string {
	if f == nil {
		return ""
	}
	switch {
	case f.Direction == "":
		return "filestore;"
	case f.Scope == "":
		return fmt.Sprintf("filestore:%s;", f.Direction)
	default:
		return fmt.Sprintf("filestore:%s,%s;", f.Direction, f.Scope)
	}
}

// Metadatas allows for a Stringer on []*Metadata
type Metadatas []*Metadata

// Network describes the IP addresses and port numbers used in a rule.
// TODO: Ensure all values either begin with $ (variable) or they are valid IPNet/int.
// TODO: Refactor Nets and Ports into structs, each with their own bool for negation.
type Network struct {
	NegateNets  bool     // Negate the full set of Networks.
	Nets        []string // Currently just []string because these can be variables $HOME_NET, not a valid IPNet.
	NegatePorts bool     // Negate the full set of ports.
	Ports       []string // Currently just []string because these can be variables $HTTP_PORTS, not just ints.
}

// DataPos indicates the data position for content matches. These should be referenced for creation
// by using their Suricata keywords and the StickyBuffer() function.
type DataPos int

const (
	pktData DataPos = iota
	fileData
	base64Data
	//
	// Suricata 4.x Sticky Buffers
	//
	// HTTP Sticky buffers
	httpAcceptEnc
	httpAccept
	httpAcceptLang
	httpConnection
	httpContentLen
	httpContentType
	httpHeaderNames
	httpProtocol
	httpReferer
	httpRequestLine
	httpResponseLine
	httpStart
	// TLS Sticky Buffers
	tlsCertSubject
	tlsCertIssuer
	tlsCertSerial
	tlsCertFingerprint
	tlsSNI
	// JA3 Sticky Buffers
	ja3Hash
	ja3String
	// SSH Sticky Buffers
	sshProto
	sshSoftware
	// Kerberos Sticky Buffers
	krb5Cname
	krb5Sname
	// DNS Sticky Buffers
	dnsQuery
	// SMB Sticky Buffers
	smbNamedPipe
	smbShare
	//
	// Suricata 5.0 Sticky Buffers
	//
	fileData5
	// HTTP Sticky Buffers
	httpAccept5
	httpAcceptEnc5
	httpAcceptLang5
	httpClientBody
	httpConnection5
	httpContentLen5
	httpContentType5
	httpCookie
	httpHeader
	httpHeaderNames5
	httpHeaderRaw
	httpHost
	httpHostRaw
	httpLocation
	httpMethod
	httpProtocol5
	httpReferer5
	httpRequestBody
	httpRequestLine5
	httpResponseBody
	httpResponseLine5
	httpServer
	httpServerBody
	httpStart5
	httpStatCode
	httpStatMsg
	httpURI
	httpURIRaw
	httpUserAgent
	// TLS Sticky Buffers
	tlsCertSubject5
	tlsCertIssuer5
	tlsCertSerial5
	tlsCertFingerprint5
	tlsSNI5
	// JA3 Sticky Buffers
	ja3Hash5
	ja3String5
	ja3sHash
	ja3sString
	// SSH Sticky Buffers
	sshProto5
	sshSoftware5
	// Kerberos Sticky Buffers - Unchanged from Suricata 4.x
	// DNS Sticky Buffers
	dnsQuery5
	// SMB - Documentation lacking. Unknown.
	//
	// Suricata 7.x Sticky Buffers
	//
	tlsCerts
	tlsRandom
	httpRequestHeader
	httpResponseHeader
	fileMagic
	tcpHdr
	udpHdr
	icmpv4Hdr
	icmpv6Hdr
	ipv4Hdr
	ipv6Hdr
	dceStubData
	dcerpcStubData
	//
	// Suricata 8.x Sticky Buffers
	//
	// QUIC Sticky Buffers
	quicSNI
	quicVersion
	quicCyuHash
	quicCyuString
	quicUA
	// JA4 Sticky Buffers
	ja4Hash
	ja4Raw
	ja4sHash
	ja4sRaw
	// SSH HASSH Sticky Buffers
	sshHassh
	sshHasshString
	sshHasshServer
	sshHasshServerString
	// SNMP Sticky Buffers
	snmpCommunity
	// IP Sticky Buffers
	ipSrc
	ipDst
	// HTTP/2 Sticky Buffers
	http2Header
	http2HeaderName
	http2HeaderValue
	// Open-ended Frame Sticky Buffer
	framePos
	// DNS Sticky Buffers
	dnsQueriesRrname
	dnsAnswersRrname
	dnsAuthoritiesRrname
	dnsAdditionalsRrname
	dnsResponseRrname
	dnsQueryName
	dnsAnswerName
	// mDNS Sticky Buffers
	mdnsQueriesRrname
	mdnsAnswersRrname
	mdnsAuthoritiesRrname
	mdnsAdditionalsRrname
	mdnsResponseRrname
	// TLS Sticky Buffers
	tlsSubjectAltName
	tlsRandomTime
	tlsRandomBytes
	tlsALPN
	// File, Kerberos & SMB Sticky Buffers
	fileName
	krb5Cname5
	krb5Sname5
	smbNamedPipe5
	smbShare5
	smbNtlmsspUser
	smbNtlmsspDomain
	// Email Sticky Buffers
	emailFrom
	emailSubject
	emailTo
	emailCc
	emailDate
	emailMessageID
	emailXMailer
	emailURL
	emailReceived
	// SMTP, FTP & PGSQL Sticky Buffers
	smtpHelo
	smtpMailFrom
	smtpRcptTo
	ftpCommand
	ftpCommandData
	ftpCompletionCode
	ftpReply
	pgsqlQuery
	// LDAP Sticky Buffers
	ldapRequestDN
	ldapResponsesDN
	ldapResponsesMessage
	ldapRequestAttributeType
	ldapResponsesAttributeType
	// SIP Sticky Buffers
	sipMethod
	sipURI
	sipRequestLine
	sipStatCode
	sipStatMsg
	sipResponseLine
	sipProtocol
	sipFrom
	sipTo
	sipVia
	sipUserAgent
	sipContentType
	sipContentLength
	// SDP Sticky Buffers
	sdpOrigin
	sdpSessionName
	sdpSessionInfo
	sdpURI
	sdpEmail
	sdpPhoneNumber
	sdpConnectionData
	sdpBandwidth
	sdpTime
	sdpRepeatTime
	sdpTimezone
	sdpEncryptionKey
	sdpAttribute
	sdpMediaMedia
	sdpMediaSessionInfo
	sdpMediaMediaInfo
	sdpMediaConnectionData
	sdpMediaEncryptionKey
	// WebSocket, NTP, SNMP, RFB Sticky Buffers
	websocketPayload
	ntpReferenceID
	snmpUSM
	rfbName
	// IKE Sticky Buffers
	ikeInitSPI
	ikeRespSPI
	ikeVendor
	ikeKeyExchangePayload
	ikeNoncePayload
	// MQTT Sticky Buffers
	mqttConnectClientID
	mqttConnectPassword
	mqttConnectProtocolString
	mqttConnectUsername
	mqttConnectWillMessage
	mqttConnectWillTopic
	mqttPublishMessage
	mqttPublishTopic
	mqttSubscribeTopic
	mqttUnsubscribeTopic
	// DNP3 & ENIP Sticky Buffers
	dnp3Data
	dnp3Data8
	enipProductName
	enipServiceName
)

// Contains both Suricata 4.x and 5.0 buffers. Some day we'll deprecate the 4.x ones.
var stickyBuffers = map[DataPos]string{
	pktData:    "pkt_data",
	fileData:   "file_data",
	base64Data: "base64_data",
	// Suricata 4.X Sticky Buffers
	// HTTP Sticky Buffers
	httpAcceptEnc:    "http_accept_enc",
	httpAccept:       "http_accept",
	httpAcceptLang:   "http_accept_lang",
	httpConnection:   "http_connection",
	httpContentLen:   "http_content_len",
	httpContentType:  "http_content_type",
	httpHeaderNames:  "http_header_names",
	httpProtocol:     "http_protocol",
	httpReferer:      "http_referer",
	httpRequestLine:  "http_request_line",
	httpResponseLine: "http_response_line",
	httpStart:        "http_start",
	// TLS Sticky Buffers
	tlsCertSubject:     "tls_cert_subject",
	tlsCertIssuer:      "tls_cert_issuer",
	tlsCertSerial:      "tls_cert_serial",
	tlsCertFingerprint: "tls_cert_fingerprint",
	tlsSNI:             "tls_sni",
	// JA3 Sticky Buffers
	ja3Hash:   "ja3_hash",
	ja3String: "ja3_string",
	// SSH Sticky Buffers
	sshProto:    "ssh_proto",
	sshSoftware: "ssh_software",
	// Kerberos Sticky Buffers
	krb5Cname: "krb5_cname",
	krb5Sname: "krb5_sname",
	// DNS Sticky Buffers
	dnsQuery: "dns_query",
	// SMB Sticky Buffers
	smbNamedPipe: "smb_named_pipe",
	smbShare:     "smb_share",
	// Suricata 5.0 Sticky Buffers
	fileData5: "file.data",
	// HTTP Sticky Buffers
	httpAccept5:       "http.accept",
	httpAcceptEnc5:    "http.accept_enc",
	httpAcceptLang5:   "http.accept_lang",
	httpClientBody:    "http.client_body",
	httpConnection5:   "http.connection",
	httpContentLen5:   "http.content_len",
	httpContentType5:  "http.content_type",
	httpCookie:        "http.cookie",
	httpHeader:        "http.header",
	httpHeaderNames5:  "http.header_names",
	httpHeaderRaw:     "http.header.raw",
	httpHost:          "http.host",
	httpHostRaw:       "http.host.raw",
	httpLocation:      "http.location",
	httpMethod:        "http.method",
	httpProtocol5:     "http.protocol",
	httpReferer5:      "http.referer",
	httpRequestBody:   "http.request_body",
	httpRequestLine5:  "http.request_line",
	httpResponseBody:  "http.response_body",
	httpResponseLine5: "http.response_line",
	httpServer:        "http.server",
	httpServerBody:    "http.server_body",
	httpStart5:        "http.start",
	httpStatCode:      "http.stat_code",
	httpStatMsg:       "http.stat_msg",
	httpURI:           "http.uri",
	httpURIRaw:        "http.uri.raw",
	httpUserAgent:     "http.user_agent",
	// TLS Sticky Buffers
	tlsCertSubject5:     "tls.cert_subject",
	tlsCertIssuer5:      "tls.cert_issuer",
	tlsCertSerial5:      "tls.cert_serial",
	tlsCertFingerprint5: "tls.cert_fingerprint",
	tlsSNI5:             "tls.sni",
	// JA3 Sticky Buffers
	ja3Hash5:   "ja3.hash",
	ja3String5: "ja3.string",
	ja3sHash:   "ja3s.hash",
	ja3sString: "ja3s.string",
	// SSH Sticky Buffers
	sshProto5:    "ssh.proto",
	sshSoftware5: "ssh.software",
	// DNS Sticky Buffers
	dnsQuery5: "dns.query",
	// Suricata 7.x Sticky Buffers
	tlsCerts:           "tls.certs",
	tlsRandom:          "tls.random",
	httpRequestHeader:  "http.request_header",
	httpResponseHeader: "http.response_header",
	fileMagic:          "file.magic",
	tcpHdr:             "tcp.hdr",
	udpHdr:             "udp.hdr",
	icmpv4Hdr:          "icmpv4.hdr",
	icmpv6Hdr:          "icmpv6.hdr",
	ipv4Hdr:            "ipv4.hdr",
	ipv6Hdr:            "ipv6.hdr",
	dceStubData:        "dce_stub_data",
	dcerpcStubData:     "dcerpc.stub_data",
	// Suricata 8.x Sticky Buffers
	// QUIC Sticky Buffers
	quicSNI:       "quic.sni",
	quicVersion:   "quic.version",
	quicCyuHash:   "quic.cyu.hash",
	quicCyuString: "quic.cyu.string",
	quicUA:        "quic.ua",
	// JA4 Sticky Buffers
	ja4Hash:  "ja4.hash",
	ja4Raw:   "ja4.raw",
	ja4sHash: "ja4s.hash",
	ja4sRaw:  "ja4s.raw",
	// SSH HASSH Sticky Buffers
	sshHassh:             "ssh.hassh",
	sshHasshString:       "ssh.hassh.string",
	sshHasshServer:       "ssh.hassh.server",
	sshHasshServerString: "ssh.hassh.server.string",
	// SNMP Sticky Buffers
	snmpCommunity: "snmp.community",
	// IP Sticky Buffers
	ipSrc: "ip.src",
	ipDst: "ip.dst",
	// HTTP/2 Sticky Buffers
	http2Header:      "http2.header",
	http2HeaderName:  "http2.header_name",
	http2HeaderValue: "http2.header_value",
	// Open-ended Frame Sticky Buffer
	framePos: "frame",
	// DNS Sticky Buffers
	dnsQueriesRrname:     "dns.queries.rrname",
	dnsAnswersRrname:     "dns.answers.rrname",
	dnsAuthoritiesRrname: "dns.authorities.rrname",
	dnsAdditionalsRrname: "dns.additionals.rrname",
	dnsResponseRrname:    "dns.response.rrname",
	dnsQueryName:         "dns.query.name",
	dnsAnswerName:        "dns.answer.name",
	// mDNS Sticky Buffers
	mdnsQueriesRrname:     "mdns.queries.rrname",
	mdnsAnswersRrname:     "mdns.answers.rrname",
	mdnsAuthoritiesRrname: "mdns.authorities.rrname",
	mdnsAdditionalsRrname: "mdns.additionals.rrname",
	mdnsResponseRrname:    "mdns.response.rrname",
	// TLS Sticky Buffers
	tlsSubjectAltName: "tls.subjectaltname",
	tlsRandomTime:     "tls.random_time",
	tlsRandomBytes:    "tls.random_bytes",
	tlsALPN:           "tls.alpn",
	// File, Kerberos & SMB Sticky Buffers
	fileName:         "file.name",
	krb5Cname5:       "krb5.cname",
	krb5Sname5:       "krb5.sname",
	smbNamedPipe5:    "smb.named_pipe",
	smbShare5:        "smb.share",
	smbNtlmsspUser:   "smb.ntlmssp_user",
	smbNtlmsspDomain: "smb.ntlmssp_domain",
	// Email Sticky Buffers
	emailFrom:      "email.from",
	emailSubject:   "email.subject",
	emailTo:        "email.to",
	emailCc:        "email.cc",
	emailDate:      "email.date",
	emailMessageID: "email.message_id",
	emailXMailer:   "email.x_mailer",
	emailURL:       "email.url",
	emailReceived:  "email.received",
	// SMTP, FTP & PGSQL Sticky Buffers
	smtpHelo:          "smtp.helo",
	smtpMailFrom:      "smtp.mail_from",
	smtpRcptTo:        "smtp.rcpt_to",
	ftpCommand:        "ftp.command",
	ftpCommandData:    "ftp.command_data",
	ftpCompletionCode: "ftp.completion_code",
	ftpReply:          "ftp.reply",
	pgsqlQuery:        "pgsql.query",
	// LDAP Sticky Buffers
	ldapRequestDN:              "ldap.request.dn",
	ldapResponsesDN:            "ldap.responses.dn",
	ldapResponsesMessage:       "ldap.responses.message",
	ldapRequestAttributeType:   "ldap.request.attribute_type",
	ldapResponsesAttributeType: "ldap.responses.attribute_type",
	// SIP Sticky Buffers
	sipMethod:        "sip.method",
	sipURI:           "sip.uri",
	sipRequestLine:   "sip.request_line",
	sipStatCode:      "sip.stat_code",
	sipStatMsg:       "sip.stat_msg",
	sipResponseLine:  "sip.response_line",
	sipProtocol:      "sip.protocol",
	sipFrom:          "sip.from",
	sipTo:            "sip.to",
	sipVia:           "sip.via",
	sipUserAgent:     "sip.user_agent",
	sipContentType:   "sip.content_type",
	sipContentLength: "sip.content_length",
	// SDP Sticky Buffers
	sdpOrigin:              "sdp.origin",
	sdpSessionName:         "sdp.session_name",
	sdpSessionInfo:         "sdp.session_info",
	sdpURI:                 "sdp.uri",
	sdpEmail:               "sdp.email",
	sdpPhoneNumber:         "sdp.phone_number",
	sdpConnectionData:      "sdp.connection_data",
	sdpBandwidth:           "sdp.bandwidth",
	sdpTime:                "sdp.time",
	sdpRepeatTime:          "sdp.repeat_time",
	sdpTimezone:            "sdp.timezone",
	sdpEncryptionKey:       "sdp.encryption_key",
	sdpAttribute:           "sdp.attribute",
	sdpMediaMedia:          "sdp.media.media",
	sdpMediaSessionInfo:    "sdp.media.session_info",
	sdpMediaMediaInfo:      "sdp.media.media_info",
	sdpMediaConnectionData: "sdp.media.connection_data",
	sdpMediaEncryptionKey:  "sdp.media.encryption_key",
	// WebSocket, NTP, SNMP, RFB Sticky Buffers
	websocketPayload: "websocket.payload",
	ntpReferenceID:   "ntp.reference_id",
	snmpUSM:          "snmp.usm",
	rfbName:          "rfb.name",
	// IKE Sticky Buffers
	ikeInitSPI:            "ike.init_spi",
	ikeRespSPI:            "ike.resp_spi",
	ikeVendor:             "ike.vendor",
	ikeKeyExchangePayload: "ike.key_exchange_payload",
	ikeNoncePayload:       "ike.nonce_payload",
	// MQTT Sticky Buffers
	mqttConnectClientID:       "mqtt.connect.clientid",
	mqttConnectPassword:       "mqtt.connect.password",
	mqttConnectProtocolString: "mqtt.connect.protocol_string",
	mqttConnectUsername:       "mqtt.connect.username",
	mqttConnectWillMessage:    "mqtt.connect.willmessage",
	mqttConnectWillTopic:      "mqtt.connect.willtopic",
	mqttPublishMessage:        "mqtt.publish.message",
	mqttPublishTopic:          "mqtt.publish.topic",
	mqttSubscribeTopic:        "mqtt.subscribe.topic",
	mqttUnsubscribeTopic:      "mqtt.unsubscribe.topic",
	// DNP3 & ENIP Sticky Buffers
	dnp3Data:        "dnp3_data",
	dnp3Data8:       "dnp3.data",
	enipProductName: "enip.product_name",
	enipServiceName: "enip.service_name",
}

func (d DataPos) String() string {
	return stickyBuffers[d]
}

// StickyBuffer returns the data position value for the string representation of a sticky buffer name (e.g. "file_data")
func StickyBuffer(s string) (DataPos, error) {
	for k, v := range stickyBuffers {
		if v == s {
			return k, nil
		}
	}
	return pktData, fmt.Errorf("%s is not a sticky buffer", s)
}

// isStickyBuffer returns true if the provided string is a known sticky buffer.
func isStickyBuffer(s string) bool {
	_, err := StickyBuffer(s)
	return err == nil
}

// Transform describes a sticky buffer transformation (e.g. dotprefix, to_lowercase, xor, pcrexform).
type Transform struct {
	Name  string
	Value string
}

// String returns a string for a Transform.
func (t Transform) String() string {
	if t.Value == "" {
		return fmt.Sprintf("%s;", t.Name)
	}
	return fmt.Sprintf("%s:%s;", t.Name, t.Value)
}

// Transforms allows for a Stringer on []*Transform.
type Transforms []*Transform

// String returns a space-separated string for all transforms.
func (ts Transforms) String() string {
	var parts []string
	for _, t := range ts {
		parts = append(parts, t.String())
	}
	return strings.Join(parts, " ")
}

// clone returns a deep copy of ts.
func (ts Transforms) clone() Transforms {
	if len(ts) == 0 {
		return nil
	}
	dst := make(Transforms, len(ts))
	for i, t := range ts {
		cp := *t
		dst[i] = &cp
	}
	return dst
}

// hasPrefix reports whether prefix is the leading part of ts.
func (ts Transforms) hasPrefix(prefix Transforms) bool {
	if len(prefix) > len(ts) {
		return false
	}
	for i, t := range prefix {
		if *t != *ts[i] {
			return false
		}
	}
	return true
}

// Content describes a rule content. A content is composed of a pattern followed by options.
type Content struct {
	// DataPosition defaults to pkt_data state, can be modified to apply to file_data, base64_data locations.
	// This value will apply to all following contents, to reset to default you must reset DataPosition during processing.
	DataPosition DataPos
	// FrameName holds the frame name when DataPosition is framePos (e.g. "dns.pdu" for frame:dns.pdu;).
	FrameName string
	// DataDirection holds an optional sticky buffer direction modifier ("to_server" or "to_client").
	DataDirection string
	// DataInstance is incremented each time a multi-buffer (e.g. dns.query) is selected again right
	// after itself; Suricata 7+ matches each selection against a separate instance of the buffer.
	DataInstance int
	// FastPattern settings for the content.
	FastPattern FastPattern
	// Pattern is the pattern match of a content (e.g. HTTP in content:"HTTP").
	Pattern []byte
	// Negate is true for negated content match.
	Negate bool
	// Options are the option associated to the content (e.g. http_header).
	Options []*ContentOption
	// Transforms is the list of transforms attached to this content (sticky buffer).
	Transforms Transforms
}

// byteMatchType describes the kinds of byte matches and comparisons that are supported.
type byteMatchType int

const (
	bUnknown byteMatchType = iota
	bExtract
	bTest
	bJump
	isDataAt
	b64Decode
	bMath
)

var byteMatchTypeVals = map[byteMatchType]string{
	bExtract:  "byte_extract",
	bJump:     "byte_jump",
	bTest:     "byte_test",
	isDataAt:  "isdataat",
	b64Decode: "base64_decode",
	bMath:     "byte_math",
}

// allbyteMatchTypeNames returns a slice of valid byte_* keywords.
func allbyteMatchTypeNames() []string {
	b := make([]string, len(byteMatchTypeVals))
	var i int
	for _, n := range byteMatchTypeVals {
		b[i] = n
		i++
	}
	return b
}

// String returns the string representation of a byte_* keyword.
func (b byteMatchType) String() string {
	return byteMatchTypeVals[b]
}

// byteMatcher returns a byteMatchType iota for a provided String.
func byteMatcher(s string) (byteMatchType, error) {
	for k, v := range byteMatchTypeVals {
		if v == s {
			return k, nil
		}
	}
	return bUnknown, fmt.Errorf("%s is not a byteMatchType* keyword", s)
}

// lenMatcher returns an lenMatchType or an error for a given string.
func lenMatcher(s string) (lenMatchType, error) {
	for k, v := range lenMatchTypeVals {
		if v == s {
			return k, nil
		}
	}
	return lUnknown, fmt.Errorf("%s is not an lenMatch keyword", s)
}

// Returns the number of mandatory parameters for a byteMatchType keyword, -1 if unknown.
func (b byteMatchType) minLen() int {
	switch b {
	case bExtract:
		return 3
	case bJump:
		return 2
	case bTest:
		return 4
	case isDataAt:
		return 1
	case b64Decode, bMath:
		return 0
	}
	return -1
}

// ByteMatch describes a byte matching operation, similar to a Content.
type ByteMatch struct {
	// DataPosition defaults to pkt_data state, can be modified to apply to file_data, base64_data locations.
	// This value will apply to all following contents, to reset to default you must reset DataPosition during processing.
	DataPosition  DataPos
	FrameName     string
	DataDirection string
	DataInstance  int
	Transforms    Transforms
	// Kind is a specific operation type we're taking.
	Kind byteMatchType
	// Negate indicates negation of a value, currently only used for isdataat.
	Negate bool
	// A variable name being extracted by byte_extract.
	Variable string
	// Number of bytes to operate on. "bytes to convert" in Snort Manual. This can be an int, or a var from byte_extract.
	NumBytes string
	// Operator for comparison in byte_test.
	Operator string
	// Value to compare against using byte_test.
	Value string
	// Offset within given buffer to operate on.
	Offset string
	// Other specifics required for jump/test here. This might make sense to pull out into a "ByteMatchOption" later.
	Options []string
}

// lenMatchType describes the type of length matches and comparisons that are supported.
type lenMatchType int

const (
	lUnknown lenMatchType = iota
	iType
	iCode
	iID
	iSeq
	uriLen
	dSize
	ipTTL
	ipID
	tcpSeq
	tcpACK
	bSize
	fileSize
	flowBytesToServer
	flowBytesToClient
	flowPktsToServer
	flowPktsToClient
	flowAge
	flowPkts
	flowBytes
	tcpMSS
	tcpWScale
)

// lenMatchTypeVals map len types to string representations.
var lenMatchTypeVals = map[lenMatchType]string{
	iType:             "itype",
	iCode:             "icode",
	iID:               "icmp_id",
	iSeq:              "icmp_seq",
	uriLen:            "urilen",
	dSize:             "dsize",
	ipTTL:             "ttl",
	ipID:              "id",
	tcpSeq:            "seq",
	tcpACK:            "ack",
	bSize:             "bsize",
	fileSize:          "filesize",
	flowBytesToServer: "flow.bytes_toserver",
	flowBytesToClient: "flow.bytes_toclient",
	flowPktsToServer:  "flow.pkts_toserver",
	flowPktsToClient:  "flow.pkts_toclient",
	flowAge:           "flow.age",
	flowPkts:          "flow.pkts",
	flowBytes:         "flow.bytes",
	tcpMSS:            "tcp.mss",
	tcpWScale:         "tcp.wscale",
}

// allLenMatchTypeNames returns a slice of string containing all length match keywords.
func allLenMatchTypeNames() []string {
	i := make([]string, len(lenMatchTypeVals))
	var j int
	for _, n := range lenMatchTypeVals {
		i[j] = n
		j++
	}
	return i
}

// String returns the string keyword for an lenMatchType.
func (i lenMatchType) String() string {
	return lenMatchTypeVals[i]
}

// LenMatch holds the values to represent an Length Match.
type LenMatch struct {
	// DataPosition defaults to pkt_data state, can be modified to apply to file_data, base64_data locations.
	// This value will apply to all following contents, to reset to default you must reset DataPosition during processing.
	DataPosition  DataPos
	FrameName     string
	DataDirection string
	DataInstance  int
	Transforms    Transforms
	Kind          lenMatchType
	Negate        bool // Negate is true for a negated comparison (e.g. dsize:!9).
	Min           int
	Max           int
	Num           int
	Operator      string
	Options       []string
}

// PCRE describes a PCRE item of a rule.
type PCRE struct {
	// DataPosition defaults to pkt_data state, can be modified to apply to file_data, base64_data locations.
	// This value will apply to all following contents, to reset to default you must reset DataPosition during processing.
	DataPosition  DataPos
	FrameName     string
	DataDirection string
	DataInstance  int
	Pattern       []byte
	Negate        bool
	Options       []byte
	Transforms    Transforms
}

// Dataset describes a Suricata dataset rule option.
type Dataset struct {
	DataPosition  DataPos
	FrameName     string
	DataDirection string
	DataInstance  int
	Transforms    Transforms
	Cmd           string
	Name          string
	Options       []string
}

// DataRep describes a Suricata datarep rule option.
type DataRep struct {
	DataPosition  DataPos
	FrameName     string
	DataDirection string
	DataInstance  int
	Transforms    Transforms
	Name          string
	Operator      string
	Value         int
	Options       []string
}

// Absent describes a Suricata absent sticky-buffer rule option (e.g. "absent;" or "absent:or_else;").
type Absent struct {
	DataPosition  DataPos
	FrameName     string
	DataDirection string
	DataInstance  int
	Transforms    Transforms
	OrElse        bool
}

// Entropy describes a Suricata entropy rule option (e.g. "entropy:bytes 16, offset 4, value > 5;").
// It is evaluated on the active sticky buffer, so it is kept as an ordered matcher.
type Entropy struct {
	DataPosition  DataPos
	FrameName     string
	DataDirection string
	DataInstance  int
	Transforms    Transforms
	// Bytes is the number of bytes to inspect. 0 inspects the rest of the buffer.
	Bytes int
	// Offset is where inspection starts within the buffer.
	Offset int
	// Operator compares the calculated entropy with Value: "" (equality, no operator written),
	// "=", "!=", "<", "<=", ">" or ">=". It is "<>" for a match strictly between Min and Max,
	// and "!<>" for a match outside of that range.
	Operator string
	// Value is the entropy value compared with when Operator is not a range.
	Value float64
	// Min and Max are the bounds of a range comparison.
	Min float64
	Max float64
}

// FastPattern describes various properties of a fast_pattern value for a content.
type FastPattern struct {
	Enabled bool
	Only    bool
	Offset  int
	Length  int
}

// ContentOption describes an option set on a rule content.
type ContentOption struct {
	// Name is the name of the option (e.g. offset).
	Name string
	// Value is the value associated to the option, default to "" for option without value.
	Value string
}

// Reference describes a gonids reference in a rule.
type Reference struct {
	// Type is the system name for the reference: (url, cve, md5, etc.)
	Type string
	// Value is the identifier in the system: (address, cvd-id, hash)
	Value string
}

// Valid keywords for extracting TLS matches. Does not include tls.store, or sticky buffers.
var tlsTags = []string{
	"ssl_version",
	"ssl_state",
	"tls.version",
	"tls.subject",
	"tls.issuerdn",
	"tls.fingerprint",
	"tls_cert_notbefore",
	"tls_cert_notafter",
	"tls.cert_notbefore",
	"tls.cert_notafter",
}

// TLSTag describes a TLS specific match (non-sticky buffer based).
type TLSTag struct {
	// Is the match negated (!).
	Negate bool
	// Key holds the thing we're inspecting (tls.version, tls.fingerprint, etc.).
	Key string
	// TODO: Consider string -> []byte and handle hex input.
	// TODO: Consider supporting []struct if we can support things like: tls.version:!1.2,!1.3
	// Value holds the value for the match.
	Value string
}

// AppLayerProtocol describes an app-layer-protocol option (app-layer-protocol:!http,final).
type AppLayerProtocol struct {
	// Negate is true if the match is negated (!).
	Negate bool
	// Value holds the protocol and any qualifiers.
	Value string
}

// StreamCmp represents a stream comparison (stream_size:both,>,20).
type StreamCmp struct {
	// Direction of traffic to inspect: server, client, both, either.
	Direction string
	// Operator is the comparison operator to apply >, <, !=, etc.
	Operator string
	// Number is the size to compare against.
	Number uint32
}

// within returns the within value for a specific content.
func within(options []*ContentOption) string {
	for _, o := range options {
		if o.Name == "within" {
			return o.Value
		}
	}
	return ""
}

// RE returns all content matches as a single and simple regexp.
func (r *Rule) RE() string {
	var re string
	for _, c := range r.Contents() {
		// A negated content requires the pattern to be absent. A simple regexp
		// cannot express absence, and emitting it as a positive match inverts the
		// rule: the result misses traffic the rule alerts on and matches traffic it
		// does not. Skip negated contents so RE stays a superset of the positive matches.
		if c.Negate {
			continue
		}
		// TODO: handle pcre, depth, offset, distance.
		if d, err := strconv.Atoi(within(c.Options)); err == nil && d > 0 {
			re += fmt.Sprintf(".{0,%d}", d)
		} else {
			re += ".*"
		}
		re += regexp.QuoteMeta(string(c.Pattern))
	}
	return re
}

// CVE extracts CVE from a rule.
func (r *Rule) CVE() string {
	for _, ref := range r.References {
		if ref.Type == "cve" {
			return ref.Value
		}
	}
	return ""
}

// LenMatchers returns all *LenMatch for a rule.
func (r *Rule) LenMatchers() []*LenMatch {
	lms := make([]*LenMatch, 0, len(r.Matchers))
	for _, m := range r.Matchers {
		if lm, ok := m.(*LenMatch); ok {
			lms = append(lms, lm)
		}
	}
	return lms
}

// Contents returns all *Content for a rule.
func (r *Rule) Contents() []*Content {
	cs := make([]*Content, 0, len(r.Matchers))
	for _, m := range r.Matchers {
		if c, ok := m.(*Content); ok {
			cs = append(cs, c)
		}
	}
	return cs
}

// LastContent returns the last *Content from Matchers
func (r *Rule) LastContent() *Content {
	for i := range r.Matchers {
		if co, ok := r.Matchers[len(r.Matchers)-i-1].(*Content); ok {
			return co
		}
	}
	return nil
}

// ByteMatchers returns all *ByteMatch for a rule.
func (r *Rule) ByteMatchers() []*ByteMatch {
	bs := make([]*ByteMatch, 0, len(r.Matchers))
	for _, m := range r.Matchers {
		if b, ok := m.(*ByteMatch); ok {
			bs = append(bs, b)
		}
	}
	return bs
}

// PCREs returns all *PCRE for a rule.
func (r *Rule) PCREs() []*PCRE {
	var ps []*PCRE
	for _, m := range r.Matchers {
		if p, ok := m.(*PCRE); ok {
			ps = append(ps, p)
		}
	}
	return ps
}

// Datasets returns all *Dataset for a rule.
func (r *Rule) Datasets() []*Dataset {
	var ds []*Dataset
	for _, m := range r.Matchers {
		if d, ok := m.(*Dataset); ok {
			ds = append(ds, d)
		}
	}
	return ds
}

// DataReps returns all *DataRep for a rule.
func (r *Rule) DataReps() []*DataRep {
	var drs []*DataRep
	for _, m := range r.Matchers {
		if d, ok := m.(*DataRep); ok {
			drs = append(drs, d)
		}
	}
	return drs
}

// Absents returns all *Absent for a rule.
func (r *Rule) Absents() []*Absent {
	var as []*Absent
	for _, m := range r.Matchers {
		if a, ok := m.(*Absent); ok {
			as = append(as, a)
		}
	}
	return as
}

// Entropies returns all *Entropy for a rule.
func (r *Rule) Entropies() []*Entropy {
	var es []*Entropy
	for _, m := range r.Matchers {
		if e, ok := m.(*Entropy); ok {
			es = append(es, e)
		}
	}
	return es
}

// String returns a string for a Dataset.
func (d Dataset) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "dataset:%s,%s", d.Cmd, d.Name)
	for _, o := range d.Options {
		fmt.Fprintf(&s, ",%s", o)
	}
	fmt.Fprintf(&s, ";")
	return s.String()
}

func (d Dataset) stickyPos() stickyPos {
	return stickyPos{pos: d.DataPosition, frameName: d.FrameName, direction: d.DataDirection, instance: d.DataInstance}
}

func (d Dataset) transforms() Transforms {
	return d.Transforms
}

// String returns a string for a DataRep.
func (d DataRep) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "datarep:%s,%s,%d", d.Name, d.Operator, d.Value)
	for _, o := range d.Options {
		fmt.Fprintf(&s, ",%s", o)
	}
	fmt.Fprintf(&s, ";")
	return s.String()
}

func (d DataRep) stickyPos() stickyPos {
	return stickyPos{pos: d.DataPosition, frameName: d.FrameName, direction: d.DataDirection, instance: d.DataInstance}
}

func (d DataRep) transforms() Transforms {
	return d.Transforms
}

// String returns a string for an Absent matcher.
func (a Absent) String() string {
	if a.OrElse {
		return "absent:or_else;"
	}
	return "absent;"
}

func (a Absent) stickyPos() stickyPos {
	return stickyPos{pos: a.DataPosition, frameName: a.FrameName, direction: a.DataDirection, instance: a.DataInstance}
}

func (a Absent) transforms() Transforms {
	return a.Transforms
}

// String returns a string for an Entropy matcher.
func (e Entropy) String() string {
	var parts []string
	if e.Bytes != 0 {
		parts = append(parts, fmt.Sprintf("bytes %d", e.Bytes))
	}
	if e.Offset != 0 {
		parts = append(parts, fmt.Sprintf("offset %d", e.Offset))
	}
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	switch e.Operator {
	case "<>":
		parts = append(parts, fmt.Sprintf("value %s-%s", f(e.Min), f(e.Max)))
	case "!<>":
		parts = append(parts, fmt.Sprintf("value !%s-%s", f(e.Min), f(e.Max)))
	case "":
		parts = append(parts, fmt.Sprintf("value %s", f(e.Value)))
	default:
		parts = append(parts, fmt.Sprintf("value %s %s", e.Operator, f(e.Value)))
	}
	return fmt.Sprintf("entropy:%s;", strings.Join(parts, ", "))
}

func (e Entropy) stickyPos() stickyPos {
	return stickyPos{pos: e.DataPosition, frameName: e.FrameName, direction: e.DataDirection, instance: e.DataInstance}
}

func (e Entropy) transforms() Transforms {
	return e.Transforms
}

func netString(netPart []string) string {
	var s strings.Builder
	// The parser keeps a list like [a,b] as the single item "a,b", so a single
	// item can still be a list. Bracket it: unbracketed, a leading ! would only
	// negate the first entry.
	group := len(netPart) > 1 || (len(netPart) == 1 && strings.Contains(netPart[0], ","))
	if group {
		fmt.Fprintf(&s, "[")
	}
	for i, n := range netPart {
		fmt.Fprintf(&s, "%s", n)
		if i < len(netPart)-1 {
			fmt.Fprintf(&s, ",")
		}
	}
	if group {
		fmt.Fprintf(&s, "]")
	}
	return s.String()
}

// String returns a string for a Network.
func (n Network) String() string {
	var s strings.Builder
	if n.NegateNets {
		fmt.Fprintf(&s, "!")
	}
	fmt.Fprintf(&s, "%s", netString(n.Nets))
	fmt.Fprintf(&s, " ")
	if n.NegatePorts {
		fmt.Fprintf(&s, "!")
	}
	fmt.Fprintf(&s, "%s", netString(n.Ports))
	return s.String()
}

// String returns a string for a FastPattern.
func (f FastPattern) String() string {
	if !f.Enabled {
		return ""
	}
	// This is an invalid state.
	if f.Only && (f.Offset != 0 || f.Length != 0) {
		return ""
	}

	var s strings.Builder
	fmt.Fprintf(&s, "fast_pattern")
	if f.Only {
		fmt.Fprintf(&s, ":only;")
		return s.String()
	}

	// "only" and "chop" modes are mutually exclusive.
	if f.Offset != 0 || f.Length != 0 {
		fmt.Fprintf(&s, ":%d,%d", f.Offset, f.Length)
	}

	fmt.Fprintf(&s, ";")
	return s.String()
}

// String returns a string for a ContentOption.
func (co ContentOption) String() string {
	switch {
	case inSlice(co.Name, []string{"depth", "distance", "offset", "within"}):
		return fmt.Sprintf("%s:%v;", co.Name, co.Value)
	case co.Name == "replace":
		return fmt.Sprintf(`%s:"%s";`, co.Name, co.Value)
	default:
		return fmt.Sprintf("%s;", co.Name)
	}
}

// String returns a string for a Reference.
func (r Reference) String() string {
	return fmt.Sprintf("reference:%s,%s;", r.Type, r.Value)
}

// String returns a string for a Content (ignoring sticky buffers.)
func (c Content) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "content:")
	if c.Negate {
		fmt.Fprintf(&s, "!")
	}
	fmt.Fprintf(&s, `"%s";`, c.FormatPattern())
	for _, o := range c.Options {
		fmt.Fprintf(&s, " %s", o)
	}
	if c.FastPattern.Enabled {
		fmt.Fprintf(&s, " %s", c.FastPattern)
	}
	return s.String()
}

func (c Content) stickyPos() stickyPos {
	return stickyPos{pos: c.DataPosition, frameName: c.FrameName, direction: c.DataDirection, instance: c.DataInstance}
}

func (c Content) transforms() Transforms {
	return c.Transforms
}

// base64DecodeString returns a string for a base64_decode ByteMatch.
func (b ByteMatch) base64DecodeString() string {
	var parts []string
	if b.NumBytes != "" {
		parts = append(parts, fmt.Sprintf("bytes %s", b.NumBytes))
	}
	if b.Offset != "" && b.Offset != "0" {
		parts = append(parts, fmt.Sprintf("offset %s", b.Offset))
	}
	// This should only be "relative" but we'll support "anything"
	parts = append(parts, b.Options...)
	if len(parts) == 0 {
		return fmt.Sprintf("%s;", byteMatchTypeVals[b.Kind])
	}
	return fmt.Sprintf("%s:%s;", byteMatchTypeVals[b.Kind], strings.Join(parts, ","))
}

// byteMathString returns a string for a byte_math ByteMatch.
func (b ByteMatch) byteMathString() string {
	var parts []string
	if b.NumBytes != "" {
		parts = append(parts, fmt.Sprintf("bytes %s", b.NumBytes))
	}
	if b.Offset != "" {
		parts = append(parts, fmt.Sprintf("offset %s", b.Offset))
	}
	if b.Operator != "" {
		parts = append(parts, fmt.Sprintf("oper %s", b.Operator))
	}
	if b.Value != "" {
		parts = append(parts, fmt.Sprintf("rvalue %s", b.Value))
	}
	if b.Variable != "" {
		parts = append(parts, fmt.Sprintf("result %s", b.Variable))
	}
	parts = append(parts, b.Options...)
	return fmt.Sprintf("byte_math:%s;", strings.Join(parts, ","))
}

// String returns a string for a ByteMatch.
func (b ByteMatch) String() string {
	// TODO: Support dataPos?
	// TODO: Write tests.
	var s strings.Builder
	fmt.Fprintf(&s, "%s:", byteMatchTypeVals[b.Kind])

	switch b.Kind {
	case bExtract:
		fmt.Fprintf(&s, "%s,%s,%s", b.NumBytes, b.Offset, b.Variable)
	case bJump:
		fmt.Fprintf(&s, "%s,%s", b.NumBytes, b.Offset)
	case bTest:
		fmt.Fprintf(&s, "%s,%s,%s,%s", b.NumBytes, b.Operator, b.Value, b.Offset)
	case isDataAt:
		if b.Negate {
			fmt.Fprintf(&s, "!")
		}
		fmt.Fprintf(&s, "%s", b.NumBytes)
	// Logic for this case is a bit different so it's handled outside.
	case b64Decode:
		return b.base64DecodeString()
	case bMath:
		return b.byteMathString()
	}
	for _, o := range b.Options {
		fmt.Fprintf(&s, ",%s", o)
	}
	fmt.Fprintf(&s, ";")
	return s.String()
}

func (b ByteMatch) stickyPos() stickyPos {
	return stickyPos{pos: b.DataPosition, frameName: b.FrameName, direction: b.DataDirection, instance: b.DataInstance}
}

func (b ByteMatch) transforms() Transforms {
	return b.Transforms
}

// String returns a string for an length match.
func (i LenMatch) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "%s:", i.Kind)
	if i.Negate {
		fmt.Fprintf(&s, "!")
	}
	switch {
	case i.Operator == "<>" || i.Operator == "-":
		fmt.Fprintf(&s, "%d%s%d", i.Min, i.Operator, i.Max)
	case i.Operator != "":
		fmt.Fprintf(&s, "%s%d", i.Operator, i.Num)
	default:
		fmt.Fprintf(&s, "%d", i.Num)
	}
	for _, o := range i.Options {
		fmt.Fprintf(&s, ",%s", o)
	}
	fmt.Fprintf(&s, ";")
	return s.String()
}

func (i LenMatch) stickyPos() stickyPos {
	return stickyPos{pos: i.DataPosition, frameName: i.FrameName, direction: i.DataDirection, instance: i.DataInstance}
}

func (i LenMatch) transforms() Transforms {
	return i.Transforms
}

// String returns a string for all of the metadata values.
func (ms Metadatas) String() string {
	var s strings.Builder
	if len(ms) < 1 {
		return ""
	}
	fmt.Fprintf(&s, "metadata:")
	for i, m := range ms {
		if i < len(ms)-1 {
			fmt.Fprintf(&s, "%s %s, ", m.Key, m.Value)
			continue
		}
		fmt.Fprintf(&s, "%s %s;", m.Key, m.Value)
	}
	return s.String()
}

func (t *TLSTag) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "%s:", t.Key)
	if t.Negate {
		fmt.Fprintf(&s, "!")
	}
	// Values for these get wrapped in `"`.
	if inSlice(t.Key, []string{"tls.issuerdn", "tls.subject", "tls.fingerprint"}) {
		fmt.Fprintf(&s, `"%s";`, t.Value)
	} else {
		fmt.Fprintf(&s, "%s;", t.Value)
	}
	return s.String()
}

func (p *AppLayerProtocol) String() string {
	if p.Negate {
		return fmt.Sprintf("app-layer-protocol:!%s;", p.Value)
	}
	return fmt.Sprintf("app-layer-protocol:%s;", p.Value)
}

func (s *StreamCmp) String() string {
	return fmt.Sprintf("stream_size:%s,%s,%d;", s.Direction, s.Operator, s.Number)
}

// Threshold describes a rule threshold option.
type Threshold struct {
	Type       string
	Track      string
	Count      int
	Seconds    int
	Multiplier int
}

// String returns a string for a Threshold.
func (t *Threshold) String() string {
	var parts []string
	if t.Type != "" {
		parts = append(parts, fmt.Sprintf("type %s", t.Type))
	}
	if t.Track != "" {
		parts = append(parts, fmt.Sprintf("track %s", t.Track))
	}
	if t.Count > 0 {
		parts = append(parts, fmt.Sprintf("count %d", t.Count))
	}
	if t.Seconds > 0 {
		parts = append(parts, fmt.Sprintf("seconds %d", t.Seconds))
	}
	if t.Multiplier > 0 {
		parts = append(parts, fmt.Sprintf("multiplier %d", t.Multiplier))
	}
	return fmt.Sprintf("threshold:%s;", strings.Join(parts, ", "))
}

// DetectionFilter describes a rule detection_filter option.
type DetectionFilter struct {
	Track    string
	Count    int
	Seconds  int
	UniqueOn string
}

// String returns a string for a DetectionFilter.
func (d *DetectionFilter) String() string {
	var parts []string
	if d.Track != "" {
		parts = append(parts, fmt.Sprintf("track %s", d.Track))
	}
	if d.Count > 0 {
		parts = append(parts, fmt.Sprintf("count %d", d.Count))
	}
	if d.Seconds > 0 {
		parts = append(parts, fmt.Sprintf("seconds %d", d.Seconds))
	}
	if d.UniqueOn != "" {
		parts = append(parts, fmt.Sprintf("unique_on %s", d.UniqueOn))
	}
	return fmt.Sprintf("detection_filter:%s;", strings.Join(parts, ", "))
}

// VersionConstraint describes a single version comparison within a Suricata requires option
// (e.g. ">= 8" or "< 8.0.3").
type VersionConstraint struct {
	Operator string
	Version  string
}

// String returns the string representation of a single VersionConstraint.
func (vc VersionConstraint) String() string {
	return fmt.Sprintf("%s %s", vc.Operator, vc.Version)
}

// Requires describes a Suricata requires rule option.
// Version is a slice of OR-separated branches, where each branch is a slice of
// AND-combined VersionConstraints (e.g. "version >= 7.0.4 < 8 | >= 8.0.3").
type Requires struct {
	Version  [][]VersionConstraint
	Features []string
	Keywords []string
}

// String returns a string for a Requires option.
func (req *Requires) String() string {
	if req == nil {
		return ""
	}
	var parts []string
	if len(req.Version) > 0 {
		var orBranches []string
		for _, andGroup := range req.Version {
			var andParts []string
			for _, vc := range andGroup {
				andParts = append(andParts, vc.String())
			}
			if len(andParts) > 0 {
				orBranches = append(orBranches, strings.Join(andParts, " "))
			}
		}
		if len(orBranches) > 0 {
			parts = append(parts, "version "+strings.Join(orBranches, " | "))
		}
	}
	for _, f := range req.Features {
		parts = append(parts, fmt.Sprintf("feature %s", f))
	}
	for _, k := range req.Keywords {
		parts = append(parts, fmt.Sprintf("keyword %s", k))
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("requires:%s;", strings.Join(parts, ", "))
}

// String returns a string for a PCRE.
func (p PCRE) String() string {
	pattern := p.Pattern
	if len(pattern) < 1 {
		return ""
	}

	// escape quote signs, if necessary
	if bytes.IndexByte(pattern, '"') > -1 {
		pattern = bytes.ReplaceAll(pattern, []byte(`"`), []byte(`\"`))
	}

	var s strings.Builder
	fmt.Fprintf(&s, "pcre:")
	if p.Negate {
		fmt.Fprintf(&s, "!")
	}
	fmt.Fprintf(&s, `"/%s/%s";`, pattern, p.Options)
	return s.String()
}

func (p PCRE) stickyPos() stickyPos {
	return stickyPos{pos: p.DataPosition, frameName: p.FrameName, direction: p.DataDirection, instance: p.DataInstance}
}

func (p PCRE) transforms() Transforms {
	return p.Transforms
}

// String returns a string for a Flowbit.
func (fb Flowbit) String() string {
	if !inSlice(fb.Action, []string{"noalert", "isset", "isnotset", "set", "unset", "toggle", "reset"}) {
		return ""
	}
	var s strings.Builder
	fmt.Fprintf(&s, "flowbits:%s", fb.Action)
	if fb.Value != "" {
		fmt.Fprintf(&s, ",%s", fb.Value)
	}
	fmt.Fprintf(&s, ";")
	return s.String()
}

// String returns a string for a Flowbit.
func (fi Flowint) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "flowint:%s", fi.Name)
	if inSlice(fi.Modifier, []string{"isset", "isnotset"}) {
		fmt.Fprintf(&s, ",%s", fi.Modifier)
	}
	if inSlice(fi.Modifier, []string{"+", "-", "=", ">", "<", ">=", "<=", "==", "!="}) && fi.Value != "" {
		fmt.Fprintf(&s, ",%s,%s", fi.Modifier, fi.Value)
	}
	fmt.Fprintf(&s, ";")
	return s.String()
}

// String returns a string for a Flowbit.
func (xb Xbit) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "xbits:%s,%s,track %s", xb.Action, xb.Name, xb.Track)
	if xb.Expire != "" {
		fmt.Fprintf(&s, ",expire %s", xb.Expire)
	}
	fmt.Fprintf(&s, ";")
	return s.String()
}

// String returns a string for a Hostbit.
func (hb Hostbit) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "hostbits:%s", hb.Action)
	if hb.Name != "" {
		fmt.Fprintf(&s, ",%s", hb.Name)
	}
	if hb.Direction != "" {
		fmt.Fprintf(&s, ",%s", hb.Direction)
	}
	fmt.Fprintf(&s, ";")
	return s.String()
}

// String returns a string for an IPRep.
func (ir IPRep) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "iprep:%s,%s,%s", ir.Side, ir.Category, ir.Operator)
	if ir.Score != "" {
		fmt.Fprintf(&s, ",%s", ir.Score)
	}
	fmt.Fprintf(&s, ";")
	return s.String()
}

// String returns a string for all ordered matchers in a rule, including sticky buffers and transforms.
func (ms Matchers) String() string {
	if len(ms) < 1 {
		return ""
	}
	var parts []string
	curPos := stickyPos{pos: pktData}
	var curTs Transforms
	for _, m := range ms {
		sp := m.stickyPos()
		ts := m.transforms()
		switch {
		case sp == curPos && ts.hasPrefix(curTs):
			// Transforms accumulate on the active buffer, so a chain that extends
			// the current one only needs the newly added transforms.
			if len(ts) > len(curTs) {
				parts = append(parts, ts[len(curTs):].String())
			}
			curTs = ts
		default:
			// A new buffer, or the chain was reset by selecting the buffer again.
			curPos, curTs = sp, ts
			parts = append(parts, sp.String())
			if len(ts) > 0 {
				parts = append(parts, ts.String())
			}
		}
		parts = append(parts, m.String())
	}
	return strings.Join(parts, " ")
}

// String returns a string for a rule.
func (r Rule) String() string {
	var s strings.Builder
	if r.Disabled {
		fmt.Fprintf(&s, "#")
	}
	fmt.Fprintf(&s, "%s %s %s ", r.Action, r.Protocol, r.Source)
	switch {
	case r.Transactional:
		fmt.Fprintf(&s, "=> ")
	case r.Bidirectional:
		fmt.Fprintf(&s, "<> ")
	default:
		fmt.Fprintf(&s, "-> ")
	}

	fmt.Fprintf(&s, `%s (msg:"%s"; `, r.Destination, escapeMsg(r.Description))

	// Pull flow out of tags if it exists, we like flow at the beginning of rules.
	if v, ok := r.Tags["flow"]; ok {
		fmt.Fprintf(&s, "flow:%s; ", v)
	}

	// Write out matchers in order (because things can be relative.)
	if len(r.Matchers) > 0 {
		fmt.Fprintf(&s, "%s ", r.Matchers)
	}

	for _, sm := range r.StreamMatches {
		fmt.Fprintf(&s, "%s ", sm)
	}

	if r.Threshold != nil {
		fmt.Fprintf(&s, "%s ", r.Threshold)
	}

	if r.DetectionFilter != nil {
		fmt.Fprintf(&s, "%s ", r.DetectionFilter)
	}

	if r.Requires != nil {
		fmt.Fprintf(&s, "%s ", r.Requires)
	}

	if r.Target != "" {
		fmt.Fprintf(&s, "target:%s; ", r.Target)
	}

	if len(r.TLSTags) > 0 {
		for _, t := range r.TLSTags {
			fmt.Fprintf(&s, "%s ", t)
		}
	}

	if len(r.Metas) > 0 {
		fmt.Fprintf(&s, "%s ", r.Metas)
	}

	for _, p := range r.AppLayerProtocols {
		fmt.Fprintf(&s, "%s ", p)
	}

	// Sort the tag names so the output does not depend on map iteration order.
	tagNames := make([]string, 0, len(r.Tags))
	for k := range r.Tags {
		if k == "flow" {
			continue
		}
		tagNames = append(tagNames, k)
	}
	sort.Strings(tagNames)
	for _, k := range tagNames {
		fmt.Fprintf(&s, "%s:%s; ", k, tagValue(k, r.Tags[k]))
	}

	for _, v := range r.Statements {
		fmt.Fprintf(&s, "%s; ", v)
	}

	if r.Filestore != nil {
		fmt.Fprintf(&s, "%s ", r.Filestore)
	}

	for _, fb := range r.Flowbits {
		fmt.Fprintf(&s, "%s ", fb)
	}

	for _, fi := range r.Flowints {
		fmt.Fprintf(&s, "%s ", fi)
	}

	for _, xb := range r.Xbits {
		fmt.Fprintf(&s, "%s ", xb)
	}

	for _, hb := range r.Hostbits {
		fmt.Fprintf(&s, "%s ", hb)
	}

	for _, ir := range r.IPReps {
		fmt.Fprintf(&s, "%s ", ir)
	}

	for _, ref := range r.References {
		fmt.Fprintf(&s, "%s ", ref)
	}

	fmt.Fprintf(&s, "sid:%d; rev:%d;)", r.SID, r.Revision)
	return s.String()

}

// tagValue returns the rule text of a tag value. Suricata requires the
// filemagic value to be double quoted (like tls.subject), so restore the
// quotes the parser stripped, keeping a leading negation outside them.
func tagValue(k, v string) string {
	if k != "filemagic" {
		return v
	}
	if strings.HasPrefix(v, "!") {
		return `!"` + v[1:] + `"`
	}
	return `"` + v + `"`
}

// ToRegexp returns a string that can be used as a regular expression
// to identify content matches in an ASCII dump of a packet capture (tcpdump -A).
func (c *Content) ToRegexp() string {
	var buffer bytes.Buffer
	for _, b := range c.Pattern {
		if b > 126 || b < 32 {
			fmt.Fprintf(&buffer, ".")
		} else {
			fmt.Fprintf(&buffer, "%c", b)
		}
	}
	return regexp.QuoteMeta(buffer.String())
}

// FormatPattern returns a string for a Pattern in a content
func (c *Content) FormatPattern() string {
	var buffer bytes.Buffer
	pipe := false
	for _, b := range c.Pattern {
		if b != ' ' && (b > 126 || b < 35 || b == ':' || b == ';' || b == '|' || b == '\\') {
			if !pipe {
				buffer.WriteByte('|')
				pipe = true
			} else {
				fmt.Fprintf(&buffer, " ")
			}
			fmt.Fprintf(&buffer, "%.2X", b)
		} else {
			if pipe {
				buffer.WriteByte('|')
				pipe = false
			}
			buffer.WriteByte(b)
		}
	}
	if pipe {
		buffer.WriteByte('|')
	}
	return buffer.String()
}

// InsertMatcher will insert an ordered matcher at a position specified.
func (r *Rule) InsertMatcher(m orderedMatcher, pos int) error {
	if pos < 0 {
		return fmt.Errorf("cannot insert matcher, position %d < 0", pos)
	}
	if pos > len(r.Matchers) {
		return fmt.Errorf("cannot insert matcher, position %d > %d", pos, len(r.Matchers))
	}

	r.Matchers = append(r.Matchers, &Content{})
	copy(r.Matchers[pos+1:], r.Matchers[pos:])
	r.Matchers[pos] = m
	return nil
}

// HasVar returns true if a variable with the provided name exists.
func (r *Rule) HasVar(s string) bool {
	for _, m := range r.Matchers {
		if b, ok := m.(*ByteMatch); ok {
			if b.Variable == s {
				return true
			}
		}
	}
	return false
}

// GetSidMsg returns a string representing a sidmsg.map entry.
func (r *Rule) GetSidMsg() string {
	var sidmsg strings.Builder
	fmt.Fprintf(&sidmsg, "%s || %s", strconv.Itoa(r.SID), r.Description)
	for _, ref := range r.References {
		fmt.Fprintf(&sidmsg, " || %s,%s", ref.Type, ref.Value)
	}
	return sidmsg.String()
}
