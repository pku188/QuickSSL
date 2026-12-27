#!/usr/bin/env ruby
#
# QuickSSL
# Quickly inspect the SSL certificate served for a domain.
# Usage: ssl <domain | URL | IP>[:port] ...
# Requires Ruby 3.0 or newer; standard library only.
# https://github.com/pku188
#
# Copyright (c) 2026 Przemysław Kucaj
# Licensed under the MIT License.
# Full license text available at https://opensource.org/licenses/MIT

require 'ipaddr'
require 'openssl'
require 'socket'
require 'timeout'

# Host and port extracted from whatever the user pasted.
class Target
  Invalid = Class.new(StandardError)
  DIGITS = [*'a'..'z', *'0'..'9'].freeze

  attr_reader :host, :port

  def initialize(input)
    # Force UTF-8 so internationalized names also work under LANG=C.
    text = input.dup.force_encoding(Encoding::UTF_8)
    raise Invalid, input.inspect unless text.valid_encoding?

    text = text.strip.downcase
               .sub(%r{\A[a-z][a-z0-9+.-]*://}, '') # scheme
               .sub(%r{[/?#].*\z}m, '')             # path, query, fragment
               .sub(/\A.*@/m, '')                   # user info

    match = text.match(/\A\[(?<host>[\h:.]+)\](?::(?<port>\d+))?\z/) ||          # [IPv6]:port
            text.match(/\A(?<host>\h*:[\h:]*:[\h:.]*)(?<port>)\z/) ||            # bare IPv6
            text.match(/\A(?<host>[^\s:\[\]]+?)\.?(?::(?<port>\d+))?\z/)         # name or IPv4
    raise Invalid, input.inspect unless match

    @host = match[:host].unicode_normalize(:nfc).split('.', -1).map { |label| to_ascii(label) }.join('.')
    @port = match[:port].to_s.empty? ? 443 : match[:port].to_i
    @ip = parse_ip?(@host)
    raise Invalid, input.inspect unless valid_host?(text) && @port.between?(1, 65_535)
  end

  def ip?
    @ip
  end

  def to_s
    name = host.include?(':') ? "[#{host}]" : host
    port == 443 ? name : "#{name}:#{port}"
  end

  private

  def parse_ip?(address)
    IPAddr.new(address)
    true
  rescue IPAddr::InvalidAddressError
    false
  end

  def valid_host?(text)
    if @host.include?(':') || text.start_with?('[') || @host.match?(/\A\d+(?:\.\d+)*\z/)
      @ip
    else
      @host.match?(/\A[a-z0-9_][a-z0-9._-]*\z/) && !@host.include?('..') && !@host.end_with?('.')
    end
  end

  # Punycode encoder (RFC 3492); Ruby's standard library does not provide one.
  def to_ascii(label)
    return label if label.ascii_only?

    codepoints = label.codepoints
    output = codepoints.select { |c| c < 128 }.pack('U*')
    basic = handled = output.length
    output << '-' if basic.positive?
    n = 128
    delta = 0
    bias = 72

    while handled < codepoints.length
      smallest = codepoints.select { |c| c >= n }.min
      delta += (smallest - n) * (handled + 1)
      n = smallest
      codepoints.each do |c|
        delta += 1 if c < n
        next unless c == n

        output << encode_delta(delta, bias)
        bias = adapt_bias(delta, handled + 1, handled == basic)
        delta = 0
        handled += 1
      end
      delta += 1
      n += 1
    end
    "xn--#{output}"
  end

  def encode_delta(value, bias)
    digits = +''
    36.step(by: 36) do |k|
      threshold = (k - bias).clamp(1, 26)
      return digits << DIGITS[value] if value < threshold

      value, digit = (value - threshold).divmod(36 - threshold)
      digits << DIGITS[threshold + digit]
    end
  end

  def adapt_bias(delta, count, first)
    delta /= first ? 700 : 2
    delta += delta / count
    k = 0
    while delta > 455
      delta /= 35
      k += 36
    end
    k + 36 * delta / (delta + 38)
  end
end

# Fetches the certificate and collects everything that is wrong with it.
class Certificate
  CONNECT_TIMEOUT = 5
  HANDSHAKE_TIMEOUT = 10
  WEAK_SIGNATURE = /(?:md[245]|sha-?1)(?!\d)/i
  MIN_RSA_BITS = 2048
  MIN_DSA_BITS = 2048
  MIN_EC_BITS = 224
  OTHER_SAN_TYPES = { 0 => 'otherName', 3 => 'x400Address', 5 => 'ediPartyName', 8 => 'RID' }.freeze

  attr_reader :ip, :tls_version

  def initialize(target)
    @target = target
    fetch
  end

  def sans
    san_entries[:display]
  end

  # Browsers ignore the CN and require IP targets to match an IP SAN (not DNS).
  def matches_host?
    if @target.ip?
      san_entries[:ip].include?(IPAddr.new(@target.host).hton)
    else
      san_entries[:dns].any? && OpenSSL::SSL.verify_certificate_identity(@leaf, @target.host)
    end
  rescue IPAddr::InvalidAddressError
    false
  end

  def expires_at
    @leaf.not_after
  end

  def days_left
    ((expires_at - Time.now) / 86_400).floor
  end

  def issuer
    organization = name_field(@leaf.issuer, 'O')
    common_name = name_field(@leaf.issuer, 'CN')
    return clean(@leaf.issuer.to_utf8) unless organization || common_name

    parts = [organization, common_name].compact.uniq
    parts.shift if parts.size == 2 && common_name.start_with?(organization)
    parts.join(' – ')
  end

  def problems
    @problems ||= begin
      list = chain_problems
      list.unshift('Certificate does not cover this domain') unless matches_host?
      list
    end
  end

  private

  def fetch
    socket = Socket.tcp(@target.host, @target.port,
                        connect_timeout: CONNECT_TIMEOUT,
                        resolv_timeout: CONNECT_TIMEOUT)
    @ip = socket.remote_address.ip_address

    ssl = OpenSSL::SSL::SSLSocket.new(socket, context)
    ssl.hostname = @target.host unless @target.ip? # SNI must not carry an IP address
    Timeout.timeout(HANDSHAKE_TIMEOUT) { ssl.connect }

    @tls_version = ssl.ssl_version
    @leaf = ssl.peer_cert or raise OpenSSL::SSL::SSLError, 'Server did not present a certificate'
    @intermediates = ssl.peer_cert_chain.to_a.drop(1)
  ensure
    socket&.close
  end

  # Accept anything during the handshake: broken certificates and outdated servers
  # are exactly what we want to look at. Trust is evaluated in chain_problems.
  def context
    OpenSSL::SSL::SSLContext.new.tap do |ctx|
      ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
      ctx.security_level = 0
      ctx.min_version = OpenSSL::SSL::TLS1_VERSION
    end
  end

  def san_entries
    @san_entries ||= begin
      entries = { dns: [], ip: [], display: [] }
      @leaf.extensions.each do |ext|
        next unless ext.oid == 'subjectAltName'

        ostr = OpenSSL::ASN1.decode(ext.to_der).value.last
        OpenSSL::ASN1.decode(ostr.value).value.each do |san|
          case san.tag
          when 2 # dNSName
            entries[:dns] << san.value
            entries[:display] << clean(san.value)
          when 7 # iPAddress
            next unless san.value.bytesize == 4 || san.value.bytesize == 16

            entries[:ip] << san.value
            entries[:display] << IPAddr.new_ntoh(san.value).to_s
          when 1 # rfc822Name
            entries[:display] << "email:#{clean(san.value)}"
          when 6 # uniformResourceIdentifier
            entries[:display] << "URI:#{clean(san.value)}"
          when 4 # directoryName
            next unless san.value.is_a?(Array) && san.value.first

            dir = OpenSSL::X509::Name.new(san.value.first.to_der).to_utf8
            entries[:display] << "DirName:#{clean(dir)}"
          else
            entries[:display] << OTHER_SAN_TYPES.fetch(san.tag, "other(tag #{san.tag})")
          end
        end
      end
      entries[:display].uniq!
      entries
    rescue OpenSSL::ASN1::ASN1Error, OpenSSL::X509::NameError
      { dns: [], ip: [], display: [] }
    end
  end

  # Returning true from the callback makes OpenSSL carry on, so all errors are reported, not just the first.
  def chain_problems
    store = OpenSSL::X509::Store.new
    store.set_default_paths
    store.purpose = OpenSSL::X509::PURPOSE_SSL_SERVER

    found = []
    chain = nil
    store.verify(@leaf, @intermediates) do |ok, ctx|
      found << describe(ctx) unless ok
      chain = ctx.chain
      true
    end
    found.concat(weak_crypto_problems(chain || [@leaf]))
    found.uniq
  end

  def weak_crypto_problems(chain)
    chain.each_with_index.each_with_object([]) do |(cert, depth), issues|
      subject = cert_label(cert, depth)
      # Root CA trust anchors are trusted by presence in the store, not their self-signature.
      unless depth.positive? && cert.issuer == cert.subject
        alg = cert.signature_algorithm
        issues << "#{subject} uses weak signature algorithm (#{clean(alg)})" if alg.match?(WEAK_SIGNATURE)
      end

      if (weak_key = weak_key_description(cert))
        issues << "#{subject} uses #{weak_key}"
      end
    end
  end

  def weak_key_description(cert)
    key = cert.public_key
    case key
    when OpenSSL::PKey::RSA
      bits = key.n.num_bits
      "weak RSA key (#{bits}-bit)" if bits < MIN_RSA_BITS
    when OpenSSL::PKey::DSA
      bits = key.p.num_bits
      "weak DSA key (#{bits}-bit)" if bits < MIN_DSA_BITS
    when OpenSSL::PKey::EC
      bits = key.group&.order&.num_bits
      "weak EC key (#{bits}-bit)" if bits && bits < MIN_EC_BITS
    end
  rescue OpenSSL::X509::CertificateError, OpenSSL::PKey::PKeyError
    nil
  end

  def describe(ctx)
    cert = ctx.current_cert
    subject = cert ? cert_label(cert, ctx.error_depth) : 'SSL certificate'

    case ctx.error
    when OpenSSL::X509::V_ERR_CERT_HAS_EXPIRED
      "#{subject} has expired"
    when OpenSSL::X509::V_ERR_CERT_NOT_YET_VALID
      "#{subject} is not valid yet (valid from #{cert.not_before.strftime('%d-%m-%Y')})"
    when OpenSSL::X509::V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
      'Self-signed certificate'
    when OpenSSL::X509::V_ERR_SELF_SIGNED_CERT_IN_CHAIN
      "Untrusted root CA: #{label(cert.subject)}"
    when OpenSSL::X509::V_ERR_UNABLE_TO_GET_ISSUER_CERT,
         OpenSSL::X509::V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
         OpenSSL::X509::V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE
      "Incomplete chain or unknown CA – missing: #{label(cert.issuer)}"
    else
      "#{subject}: #{ctx.error_string}"
    end
  end

  def cert_label(cert, depth)
    depth.zero? ? 'SSL certificate' : "CA certificate '#{label(cert.subject)}'"
  end

  def label(name)
    name_field(name, 'CN') || clean(name.to_utf8)
  end

  def name_field(name, field)
    _, value, type = name.to_a.assoc(field)
    return nil unless value

    cleaned = clean(decode_asn1_string(value, type))
    cleaned.empty? ? nil : cleaned
  end

  def decode_asn1_string(value, type)
    encoding = case type
               when OpenSSL::ASN1::BMPSTRING then Encoding::UTF_16BE
               when OpenSSL::ASN1::UNIVERSALSTRING then Encoding::UTF_32BE
               when OpenSSL::ASN1::T61STRING then Encoding::ISO_8859_1
               else return value
               end
    value.dup.force_encoding(encoding).encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
  end

  # Certificate fields come from a remote server; never let them send escape codes to the terminal.
  def clean(text)
    text.dup.force_encoding(Encoding::UTF_8).scrub('?').gsub(/[[:cntrl:]]/, '?')
  end
end

# Prints the results.
class Report
  COLORS = { red: '1;31', green: '1;32', yellow: '1;33', blue: '1;34', purple: '1;35', white: '1;37' }.freeze
  EXPIRY_WARNING_DAYS = 14
  OUTDATED_TLS = %w[TLSv1 TLSv1.1].freeze

  def initialize(out = $stdout)
    @out = out
    @color = out.respond_to?(:tty?) && out.tty? && ENV['NO_COLOR'].to_s.empty?
  end

  def certificate(target, cert)
    days = cert.days_left
    header(target, "#{cert.ip}, #{cert.tls_version}")
    row('SANs', cert.sans.empty? ? 'none' : cert.sans.join('  '), cert.matches_host? ? :yellow : :red)
    row('Expires', "#{cert.expires_at.strftime('%d-%m-%Y')} (#{remaining(days)})", expiry_color(days))
    row('Issuer', cert.issuer, :purple)
    @out.puts
    line("! Outdated protocol #{cert.tls_version}", :yellow) if OUTDATED_TLS.include?(cert.tls_version)
    cert.problems.each { |problem| line("✘ #{problem}", :red) }
    line('✔ Certificate is valid', :green) if cert.problems.empty?
  end

  def failure(target, message)
    header(target)
    line("✘ #{message}", :red)
  end

  private

  def header(target, details = nil)
    @out.puts
    @out.puts " #{paint(target, :white)}#{" (#{details})" if details}"
  end

  def row(name, value, color)
    @out.puts " #{"#{name}:".ljust(9)}#{paint(value, color)}"
  end

  def line(text, color)
    @out.puts " #{paint(text, color)}"
  end

  def paint(text, color)
    @color ? "\e[#{COLORS.fetch(color)}m#{text}\e[0m" : text.to_s
  end

  def expiry_color(days)
    return :red if days.negative?

    days <= EXPIRY_WARNING_DAYS ? :yellow : :blue
  end

  def remaining(days)
    case days
    when 0 then 'within 24 hours'
    when 1 then 'in 1 day'
    when 2.. then "in #{days} days"
    when -1 then 'expired within the last 24 hours'
    when -2 then 'expired 1 day ago'
    else "expired #{-days - 1} days ago"
    end
  end
end

def check(input, report)
  target = Target.new(input)
  cert = Certificate.new(target)
  report.certificate(target, cert)
  cert.problems.empty? ? 0 : 1
rescue Target::Invalid => e
  warn "\n Invalid domain: #{e.message}"
  2
rescue SocketError
  report.failure(target, 'Could not resolve the domain name')
  2
rescue Timeout::Error, Errno::ETIMEDOUT
  report.failure(target, 'Connection timed out')
  2
rescue OpenSSL::SSL::SSLError => e
  report.failure(target, "TLS error: #{e.message}")
  2
rescue SystemCallError, IOError => e
  report.failure(target, "Could not connect: #{e.message}")
  2
end

if $PROGRAM_NAME == __FILE__
  if ARGV.empty? || (ARGV & %w[-h --help]).any?
    puts 'Usage: ssl <domain | URL | IP>[:port] ...'
    exit(ARGV.empty? ? 2 : 0)
  end

  begin
    report = Report.new
    exit ARGV.map { |input| check(input, report) }.max
  rescue Interrupt
    exit 130
  end
end
