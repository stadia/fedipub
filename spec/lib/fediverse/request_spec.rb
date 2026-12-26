require 'rails_helper'
require 'fediverse/request'

module Fediverse
  RSpec.describe Request do
    describe '.dereference' do
      context 'when value is a hash' do
        it 'returns the hash' do
          expect(described_class.dereference({})).to eq({})
        end
      end

      context 'when value is a string' do
        it 'returns a Hash' do
          VCR.use_cassette 'fediverse/request/get_actor_200' do
            expect(described_class.dereference('https://mamot.fr/users/mtancoigne')).to be_a Hash
          end
        end

        it 'falls back to the original JSON when JSON-LD compaction fails' do
          json = {
            '@context' => 'https://www.w3.org/ns/activitystreams',
            'id'       => 'https://example.com/actors/1',
            'type'     => 'Person',
          }
          allow(Fedipub::Utils::JsonRequest).to receive(:get_json).and_return(json)
          allow(JSON::LD::API).to receive(:compact).and_raise(
            JSON::LD::JsonLdError::ProtectedTermRedefinition,
            'protected term redefinition'
          )

          expect(described_class.dereference('https://example.com/actors/1')).to eq(json)
        end

        [Faraday::TimeoutError, Faraday::ConnectionFailed].each do |error|
          it "propagates #{error} so callers can distinguish transient network failures" do
            allow(Fedipub::Utils::JsonRequest).to receive(:get_json).and_raise(error, 'failed')

            expect { described_class.dereference('https://example.com/objects/1') }.to raise_error(error)
          end
        end

        it 'returns nil and logs a warning on URI::InvalidURIError' do
          allow(Fedipub::Utils::JsonRequest).to receive(:get_json).and_raise(URI::InvalidURIError, 'bad uri')
          allow(Fedipub.logger).to receive(:warn)

          expect(described_class.dereference('https://example.com/objects/1')).to be_nil
          expect(Fedipub.logger).to have_received(:warn)
        end

        it 'falls back to the original JSON when a remote @context fetch times out via JsonRequest' do
          context_url = 'https://slow.example/context.jsonld'
          json = {
            '@context' => context_url,
            'id'       => 'https://example.com/objects/1',
            'type'     => 'Note',
          }
          allow(Fedipub::Utils::JsonRequest).to receive(:get_json).and_return(json)
          allow(Fedipub::Utils::JsonRequest).to receive(:json_ld_document_loader)
            .with(context_url, anything).and_raise(Faraday::TimeoutError, 'execution expired')

          expect(described_class.dereference('https://example.com/objects/1')).to eq(json)
        end

        it 'returns nil when the dereferenced JSON is not an object' do
          allow(Fedipub::Utils::JsonRequest).to receive(:get_json).and_return(%w[not a hash])

          expect(described_class.dereference('https://example.com/objects/1')).to be_nil
        end
      end
    end
  end
end
