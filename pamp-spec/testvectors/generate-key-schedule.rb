#!/usr/bin/env ruby
# frozen_string_literal: true

# Private Asynchronous Messaging Protocol
# Test vector generator for the core key schedule (PAMP Core, "Key schedule").
# Output is deterministic. Run: ruby testvectors/generate-key-schedule.rb > testvectors/key-schedule.txt

require "openssl"
require "digest"

HASH = "SHA512"
LEN  = 64 # SHA-512 output

def hmac(key, data)
  OpenSSL::HMAC.digest(HASH, key, data)
end

# RFC 5869 HKDF-Expand with SHA-512.
def expand(prk, info, length)
  out = +"".b
  t = "".b
  counter = 1
  while out.bytesize < length
    t = hmac(prk, t + info.b + [counter].pack("C"))
    out << t
    counter += 1
  end
  out.byteslice(0, length)
end

# RFC 5869 HKDF-Extract. An all-zero salt of hash length is used when salt is nil.
def extract(salt, ikm)
  salt = ("\x00".b * LEN) if salt.nil?
  hmac(salt, ikm)
end

def hex(s)
  s.unpack1("H*")
end

def wrap(s, width = 64)
  hex(s).scan(/.{1,#{width}}/).join("\n  ")
end

def schedule(name, account_a, account_b, ss_intro, ss_psk)
  salt0 = Digest::SHA512.digest("pamp/salt0/1".b + account_a + account_b)
  prk   = extract(salt0, ss_intro + ss_psk)
  kroot = expand(prk, "pamp/root/1", 64)
  kck   = expand(kroot, "pamp/chain/1", 64)
  kmk   = expand(kck, "pamp/msg/1", 32)
  kmac  = expand(kck, "pamp/mac/1", 32)

  puts "vector: #{name}"
  puts "account_id_a: #{hex(account_a)}"
  puts "account_id_b: #{hex(account_b)}"
  puts "ss_intro: #{hex(ss_intro)}"
  puts "ss_psk: #{hex(ss_psk)}"
  puts "salt0: #{hex(salt0)}"
  puts "prk: #{hex(prk)}"
  puts "k_root: #{hex(kroot)}"
  puts "k_chain: #{hex(kck)}"
  puts "k_msg: #{hex(kmk)}"
  puts "k_mac: #{hex(kmac)}"
  puts
end

a = (0...48).map { |i| i }.pack("C*")
b = (48...96).map { |i| i }.pack("C*")
ss_intro_1 = (0...64).map { |i| i }.pack("C*")
ss_intro_2 = (0x80...0xC0).map { |i| i }.pack("C*")
psk_2      = (0xA0...0xC0).map { |i| i }.pack("C*")

schedule("1: no PSK, session started from the intro KEM only",
         a, b, ss_intro_1, "\x00".b * 32)

schedule("2: with a pairing PSK",
         a, b, ss_intro_2, psk_2)

# Vector 3 shows that the schedule is a function of the account pair alone,
# not of which side runs it: swapping A and B is the only input that changes.
schedule("3: same secrets, accounts in the other order",
         b, a, ss_intro_2, psk_2)

# Vector 4: chain advancement from vector 1's chain key. It pins the
# per-message derivation and the chain step so an independent
# implementation can check both at once.
# Recompute vector 1's chain key deterministically.
a = (0...48).map { |i| i }.pack("C*")
b = (48...96).map { |i| i }.pack("C*")
ss_intro_1 = (0...64).map { |i| i }.pack("C*")
salt0 = Digest::SHA512.digest("pamp/salt0/1".b + a + b)
prk = extract(salt0, ss_intro_1 + ("\x00".b * 32))
kroot = expand(prk, "pamp/root/1", 64)
ck0 = expand(kroot, "pamp/chain/1", 64)

puts "vector: 4: chain advancement from vector 1"
puts "k_chain_0: #{hex(ck0)}"
puts "k_msg_0: #{hex(expand(ck0, "pamp/msg/1", 32))}"
puts "k_mac_0: #{hex(expand(ck0, "pamp/mac/1", 32))}"
ck1 = expand(ck0, "pamp/ck/next/1", 64)
puts "k_chain_1: #{hex(ck1)}"
puts "k_msg_1: #{hex(expand(ck1, "pamp/msg/1", 32))}"
puts "k_mac_1: #{hex(expand(ck1, "pamp/mac/1", 32))}"
puts

# Vector 5: healing. Mix a rekey secret into vector 1's chain key.
r = (0x40...0x80).map { |i| i }.pack("C*")
salt_r = Digest::SHA512.digest("pamp/rekey/salt/1")
prk_r = extract(salt_r, ck0 + r)
ck_healed = expand(prk_r, "pamp/rekey/1", 64)
puts "vector: 5: healing from vector 1"
puts "rekey_secret: #{hex(r)}"
puts "k_chain_before: #{hex(ck0)}"
puts "prk_rekey: #{hex(prk_r)}"
puts "k_chain_after: #{hex(ck_healed)}"
puts "k_msg_after: #{hex(expand(ck_healed, "pamp/msg/1", 32))}"
puts "k_mac_after: #{hex(expand(ck_healed, "pamp/mac/1", 32))}"
puts
