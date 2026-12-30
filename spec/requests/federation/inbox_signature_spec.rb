# frozen_string_literal: true

require 'rails_helper'

RSpec.describe 'Inbox HTTP Signature Verification', type: :request do
  let(:actor) { FactoryBot.create :local_actor }
  let(:inbox_path) { fedipub.server_actor_inbox_path(actor) }
  let(:payload) { { '@context' => 'https://www.w3.org/ns/activitystreams', 'id' => 'https://remote.example/activity/1', 'type' => 'Follow', 'actor' => 'https://remote.example/actor', 'object' => actor.federated_url }.to_json }

  def request_digest(body)
    "SHA-256=#{Base64.strict_encode64(OpenSSL::Digest.new('SHA256').digest(body))}"
  end

  def base_signature_headers(body, digest: true)
    {
      'Host'         => 'www.example.com',
      'Date'         => Time.current.httpdate,
      'Digest'       => (request_digest(body) if digest),
      'Content-Type' => 'application/activity+json',
    }.compact
  end

  def build_signature_request(body, digest: true)
    Faraday.default_connection.build_request(:post) do |r|
      r.url "http://www.example.com#{inbox_path}"
      r.body = body
      base_signature_headers(body, digest: digest).each { |key, value| r.headers[key] = value }
    end
  end

  def signature_headers_for(signing_actor, body, legacy_signature: false, digest: true)
    request = build_signature_request(body, digest: digest)
    Fediverse::Signature.sign(sender: signing_actor, request: request, legacy_signature: legacy_signature)
    request.headers.to_h
  end

  shared_examples 'a signed inbox' do
    it 'rejects unsigned POST with 401' do
      post inbox_path, params: payload, headers: { 'Content-Type' => 'application/activity+json' }
      expect(response).to have_http_status(:unauthorized)
    end

    it 'rejects a signed request when the payload actor does not match the signed actor' do
      signing_actor = FactoryBot.create(:user).fedipub_actor

      allow(Fedipub::Actor).to receive(:find_or_create_by_federation_url)
        .with(signing_actor.federated_url).and_return(signing_actor)

      post inbox_path, params: payload, headers: signature_headers_for(signing_actor, payload)

      expect(response).to have_http_status(:unauthorized)
    end

    it 'logs failure context including remote_ip and payload actor on signature failure' do
      allow(Fedipub.logger).to receive(:warn)

      post inbox_path,
           params:  payload,
           headers: { 'Content-Type' => 'application/activity+json' }

      expect(response).to have_http_status(:unauthorized)
      expect(Fedipub.logger).to have_received(:warn) do |&block|
        log = block.call
        expect(log).to include(
          message:   a_string_starting_with('Signature verification failed'),
          remote_ip: '127.0.0.1',
          actor:     'https://remote.example/actor'
        )
      end
    end

    it 'tolerates a non-JSON body when logging failure context' do
      allow(Fedipub.logger).to receive(:warn)

      post inbox_path,
           params:  'not-json-at-all',
           headers: { 'Content-Type' => 'application/activity+json' }

      expect(response).to have_http_status(:unauthorized)
      expect(Fedipub.logger).to have_received(:warn) do |&block|
        log = block.call
        expect(log).to include(
          message: a_string_starting_with('Signature verification failed'),
          actor:   nil
        )
      end
    end

    [false, true].each do |legacy_signature|
      it "accepts a valid #{legacy_signature ? 'draft-cavage-12' : 'RFC9421'} signed request whose payload actor matches the signed actor" do
        signing_actor = FactoryBot.create(:user).fedipub_actor
        matching_payload = {
          '@context' => 'https://www.w3.org/ns/activitystreams',
          'id'       => 'https://remote.example/activity/2',
          'type'     => 'Follow',
          'actor'    => signing_actor.federated_url,
          'object'   => actor.federated_url,
        }.to_json

        allow(Fedipub::Actor).to receive(:find_or_create_by_federation_url)
          .with(signing_actor.federated_url).and_return(signing_actor)
        allow(Fediverse::Inbox).to receive_messages(dispatch_request: true, maybe_forward: nil)

        post inbox_path,
             params:  matching_payload,
             headers: signature_headers_for(signing_actor, matching_payload, legacy_signature: legacy_signature)

        expect(response).to have_http_status(:created)
        expect(Fediverse::Inbox).to have_received(:dispatch_request)
      end
    end

    it 'rejects a signed request whose body does not match its digest' do
      signing_actor = FactoryBot.create(:user).fedipub_actor
      allow(Fedipub::Actor).to receive(:find_or_create_by_federation_url)
        .with(signing_actor.federated_url).and_return(signing_actor)

      post inbox_path,
           params:  payload.sub('Follow', 'Delete'),
           headers: signature_headers_for(signing_actor, payload)

      expect(response).to have_http_status(:unauthorized)
    end

    context 'with a matching signed payload' do
      let(:signing_actor) { FactoryBot.create(:user).fedipub_actor }
      let(:matching_payload) do
        {
          '@context' => 'https://www.w3.org/ns/activitystreams',
          'id'       => 'https://remote.example/activity/3',
          'type'     => 'Follow',
          'actor'    => signing_actor.federated_url,
          'object'   => actor.federated_url,
        }.to_json
      end

      before do
        allow(Fedipub::Actor).to receive(:find_or_create_by_federation_url)
          .with(signing_actor.federated_url).and_return(signing_actor)
        allow(Fediverse::Inbox).to receive_messages(dispatch_request: true, maybe_forward: nil)
      end

      it 'accepts an RFC9421 request carrying only Content-Digest' do
        post inbox_path, params: matching_payload, headers: signature_headers_for(signing_actor, matching_payload, digest: false)
        expect(response).to have_http_status(:created)
      end

      it 'rejects a request where one of the digest headers does not match the body' do
        headers = signature_headers_for(signing_actor, matching_payload).merge('Digest' => request_digest('tampered'))
        post inbox_path, params: matching_payload, headers: headers
        expect(response).to have_http_status(:unauthorized)
      end

      context 'when the payload claims to come from another actor' do
        let(:victim) { FactoryBot.create(:user).fedipub_actor }
        let(:victim_payload) { JSON.parse(matching_payload).merge('actor' => victim.federated_url).to_json }

        it 'uses the key owner, not a decoy draft-cavage-12 keyId, as the signer' do
          headers = signature_headers_for(signing_actor, victim_payload, legacy_signature: true)
          headers['Signature'] = headers['Signature'].sub('keyId=', %(xkeyId="#{victim.key_id}",keyId=))
          post inbox_path, params: victim_payload, headers: headers
          expect(response).to have_http_status(:unauthorized)
        end

        it 'uses the key owner, not a decoy RFC9421 parameter, as the signer' do
          # Hand-built signature, so the decoy parameter can come before the real keyid
          content_digest = "sha-256=:#{Base64.strict_encode64(OpenSSL::Digest.new('SHA256').digest(victim_payload))}:"
          params = %[("@method" "@target-uri" "content-digest");created=#{Time.now.to_i};dkeyid="#{victim.key_id}";keyid="#{signing_actor.key_id}"]
          base = [
            '"@method": POST',
            %("@target-uri": http://www.example.com#{inbox_path}),
            %("content-digest": #{content_digest}),
            %("@signature-params": #{params}),
          ].join("\n")
          key = OpenSSL::PKey::RSA.new(signing_actor.private_key, Rails.application.credentials.secret_key_base)
          signature = Base64.strict_encode64(key.sign(OpenSSL::Digest.new('SHA256'), base))

          post inbox_path, params: victim_payload, headers: base_signature_headers(victim_payload, digest: false).merge(
            'Content-Digest'  => content_digest,
            'Signature-Input' => "sig1=#{params}",
            'Signature'       => "sig1=:#{signature}:"
          )
          expect(response).to have_http_status(:unauthorized)
        end
      end

      it 'rejects a draft-cavage-12 signature with duplicated keyId parameters' do
        headers = signature_headers_for(signing_actor, matching_payload, legacy_signature: true)
        headers['Signature'] = %(keyId="https://remote.example/actor#main-key",#{headers['Signature']})
        post inbox_path, params: matching_payload, headers: headers
        expect(response).to have_http_status(:unauthorized)
      end

      it 'rewinds the body so signed non-JSON and non-object JSON payloads pass digest checks and return 422' do
        ['not-json-at-all', '[1, 2, 3]', '"hello"'].each do |invalid_body|
          post inbox_path, params: invalid_body, headers: signature_headers_for(signing_actor, invalid_body)
          expect(response).to have_http_status(:unprocessable_content)
        end
      end
    end

    context 'when receiving a Delete activity' do
      let(:unknown_actor_url) { 'https://remote.example/users/gone' }

      def delete_payload(actor_field:, object_field:, type: 'Delete')
        {
          '@context' => 'https://www.w3.org/ns/activitystreams',
          'id'       => 'https://remote.example/activities/delete-1',
          'type'     => type,
          'actor'    => actor_field,
          'object'   => object_field,
        }.to_json
      end

      def signed_like_headers(key_id)
        {
          'Content-Type' => 'application/activity+json',
          'Signature'    => %(keyId="#{key_id}",algorithm="rsa-sha256",headers="(request-target) host date",signature="invalid"),
        }
      end

      it 'returns 202 without remote lookup or DB writes for an unknown actor self-Delete' do
        allow(Fediverse::Webfinger).to receive(:fetch_actor_url)
        allow(Fediverse::Signature).to receive(:verify_sender!)
        path = inbox_path
        body = delete_payload(actor_field: unknown_actor_url, object_field: unknown_actor_url)
        actor_count = Fedipub::Actor.count
        activity_count = Fedipub::Activity.count

        post path, params: body, headers: signed_like_headers("#{unknown_actor_url}#main-key")

        aggregate_failures do
          expect(response).to have_http_status(:accepted)
          expect(Fediverse::Webfinger).not_to have_received(:fetch_actor_url)
          expect(Fediverse::Signature).not_to have_received(:verify_sender!)
          expect([Fedipub::Actor.count, Fedipub::Activity.count]).to eq([actor_count, activity_count])
        end
      end

      it 'returns 202 when object is an object hash with matching id' do
        allow(Fediverse::Webfinger).to receive(:fetch_actor_url)
        path = inbox_path
        body = delete_payload(
          actor_field:  unknown_actor_url,
          object_field: { 'id' => unknown_actor_url, 'type' => 'Tombstone' }
        )
        actor_count = Fedipub::Actor.count
        activity_count = Fedipub::Activity.count

        post path, params: body, headers: signed_like_headers("#{unknown_actor_url}#main-key")

        aggregate_failures do
          expect(response).to have_http_status(:accepted)
          expect(Fediverse::Webfinger).not_to have_received(:fetch_actor_url)
          expect([Fedipub::Actor.count, Fedipub::Activity.count]).to eq([actor_count, activity_count])
        end
      end

      it 'returns 202 when actor is also an object hash with matching id' do
        allow(Fediverse::Webfinger).to receive(:fetch_actor_url)
        body = delete_payload(
          actor_field:  { 'id' => unknown_actor_url },
          object_field: { 'id' => unknown_actor_url }
        )

        post inbox_path, params: body, headers: signed_like_headers("#{unknown_actor_url}#main-key")

        aggregate_failures do
          expect(response).to have_http_status(:accepted)
          expect(Fediverse::Webfinger).not_to have_received(:fetch_actor_url)
        end
      end

      it 'acknowledges an unsigned self-Delete of a known distant actor without dispatching it', :aggregate_failures do
        known_actor = FactoryBot.create :distant_actor
        body = delete_payload(actor_field: known_actor.federated_url, object_field: known_actor.federated_url)
        allow(Fediverse::Inbox).to receive(:dispatch_request)

        post inbox_path, params: body, headers: { 'Content-Type' => 'application/activity+json' }

        expect(response).to have_http_status(:accepted)
        expect(Fediverse::Inbox).not_to have_received(:dispatch_request)
      end

      it 'acknowledges a self-Delete signed by a different actor without dispatching it', :aggregate_failures do
        known_actor = FactoryBot.create :distant_actor
        other_actor = FactoryBot.create(:user).fedipub_actor
        body = delete_payload(actor_field: known_actor.federated_url, object_field: known_actor.federated_url)
        allow(Fedipub::Actor).to receive(:find_or_create_by_federation_url)
          .with(other_actor.federated_url).and_return(other_actor)
        allow(Fediverse::Inbox).to receive(:dispatch_request)

        post inbox_path, params: body, headers: signature_headers_for(other_actor, body)

        expect(response).to have_http_status(:accepted)
        expect(Fediverse::Inbox).not_to have_received(:dispatch_request)
      end

      it 'acknowledges a self-Delete without dispatching when the signer lookup times out', :aggregate_failures do
        known_actor = FactoryBot.create :distant_actor
        body = delete_payload(actor_field: known_actor.federated_url, object_field: known_actor.federated_url)
        allow(Fediverse::Signature).to receive(:verify_sender!).and_raise(Faraday::TimeoutError)
        allow(Fediverse::Inbox).to receive(:dispatch_request)

        post inbox_path, params: body, headers: signed_like_headers("#{known_actor.federated_url}#main-key")

        expect(response).to have_http_status(:accepted)
        expect(Fediverse::Inbox).not_to have_received(:dispatch_request)
      end

      it 'dispatches a verified self-Delete of a known distant actor and responds with 202', :aggregate_failures do
        known_actor = FactoryBot.create :distant_actor
        body = delete_payload(actor_field: known_actor.federated_url, object_field: known_actor.federated_url)
        allow(Fediverse::Signature).to receive(:verify_sender!).and_return(known_actor)
        allow(Fediverse::Inbox).to receive(:dispatch_request).and_return(true)
        allow(Fediverse::Inbox).to receive(:maybe_forward)

        post inbox_path, params: body, headers: signature_headers_for(actor, body)

        expect(response).to have_http_status(:accepted)
        expect(Fediverse::Inbox).to have_received(:dispatch_request).once
      end

      it 'returns 401 for an unsigned self-Delete targeting a local actor URL' do
        body = delete_payload(actor_field: actor.federated_url, object_field: actor.federated_url)

        post inbox_path, params: body, headers: { 'Content-Type' => 'application/activity+json' }

        expect(response).to have_http_status(:unauthorized)
      end

      it 'returns 401 for an unsigned self-Delete targeting a local actor URL with an uppercase host' do
        uri = URI.parse(actor.federated_url)
        uri.host = uri.host.upcase
        body = delete_payload(actor_field: uri.to_s, object_field: uri.to_s)

        post inbox_path, params: body, headers: { 'Content-Type' => 'application/activity+json' }

        expect(response).to have_http_status(:unauthorized)
      end

      it 'still verifies signatures when an unknown actor deletes another object' do
        body = delete_payload(actor_field: unknown_actor_url, object_field: 'https://remote.example/notes/1')

        post inbox_path, params: body, headers: { 'Content-Type' => 'application/activity+json' }

        expect(response).to have_http_status(:unauthorized)
      end

      it 'still verifies signatures for non-Delete activities where actor equals object' do
        body = delete_payload(actor_field: unknown_actor_url, object_field: unknown_actor_url, type: 'Update')

        post inbox_path, params: body, headers: { 'Content-Type' => 'application/activity+json' }

        expect(response).to have_http_status(:unauthorized)
      end

      it 'does not raise 500 for non-object JSON bodies' do
        ['[1, 2, 3]', '"actor"', '123', 'null'].each do |non_object_body|
          post inbox_path, params: non_object_body, headers: { 'Content-Type' => 'application/activity+json' }
          expect(response).to have_http_status(:unauthorized)
        end
      end

      it 'logs no payload actor for a JSON string body' do
        allow(Fedipub.logger).to receive(:warn)

        post inbox_path, params: '"actor"', headers: { 'Content-Type' => 'application/activity+json' }

        expect(Fedipub.logger).to have_received(:warn) do |&block|
          expect(block.call).to include(actor: nil)
        end
      end

      ['mailto:abc', 'http://exa mple', 'urn:x', 'ftp://remote.example/x', 'https:///x', '', nil, 42, ['https://remote.example/x'], {}].each do |id|
        it "still verifies signatures when actor and object are #{id.inspect}" do
          post inbox_path,
               params:  delete_payload(actor_field: id, object_field: id),
               headers: { 'Content-Type' => 'application/activity+json' }

          expect(response).to have_http_status(:unauthorized)
        end
      end

      it 'still verifies signatures when the actor id is invalid UTF-8' do
        body = delete_payload(actor_field: 'https://remote.example/BAD', object_field: 'https://remote.example/BAD').b.gsub('BAD', "\xFF".b)

        post inbox_path, params: body, headers: { 'Content-Type' => 'application/ld+json; profile="https://www.w3.org/ns/activitystreams"' }

        expect(response).to have_http_status(:unauthorized)
      end

      it 'does not skip a self-Delete with an unsupported content type' do
        body = delete_payload(actor_field: unknown_actor_url, object_field: unknown_actor_url)

        post inbox_path, params: body, headers: { 'Content-Type' => 'text/plain' }

        expect(response).to have_http_status(:unauthorized)
      end
    end

    context 'when remote lookups fail or time out' do
      let(:remote_signer_url) { 'https://slow.example/users/alice' }

      def remote_signature_headers(body)
        base_signature_headers(body).merge(
          'Signature' => %(keyId="#{remote_signer_url}#main-key",algorithm="rsa-sha256",headers="(request-target) host date digest",signature="invalid")
        )
      end

      it 'returns 401 when signer lookup times out' do
        allow(Fedipub::Utils::JsonRequest).to receive(:get_json).with(remote_signer_url, anything).and_raise(Faraday::TimeoutError, 'execution expired')

        post inbox_path, params: payload, headers: remote_signature_headers(payload)

        expect(response).to have_http_status(:unauthorized)
      end

      [
        { 'id' => 'https://slow.example/users/alice', 'type' => 'Person', 'publicKey' => [1] },
        { 'id' => 'https://slow.example/users/alice', 'type' => 'Person', 'publicKey' => 'https://slow.example/users/alice#main-key' },
        { 'id' => 'https://slow.example/users/alice', 'type' => 'Person', 'endpoints' => 'https://slow.example/inbox' },
        { 'id' => 'https://slow.example/users/alice', 'type' => 'Person', 'preferredUsername' => "alice\xFF".b },
        { 'id' => 'https://slow.example/users/alice', 'type' => 'Person', 'summary' => "bio\xFF".b },
        { 'id' => 'https://slow.example/users/alice', 'type' => 'Person', 'inbox' => "https://slow.example/\xFF".b },
      ].each do |malformed_actor|
        it "returns 401 instead of 500 for malformed signer payload #{malformed_actor.except('id', 'type').keys.join(',')}" do
          allow(Fedipub::Utils::JsonRequest).to receive(:get_json).with(remote_signer_url, anything).and_return(malformed_actor)

          post inbox_path, params: payload, headers: remote_signature_headers(payload)

          expect(response).to have_http_status(:unauthorized)
        end
      end

      it 'returns 401 instead of 500 when signer lookup raises RecordNotUnique' do
        allow(Fedipub::Actor).to receive(:find_or_create_by_federation_url).with(remote_signer_url).and_raise(ActiveRecord::RecordNotUnique)

        post inbox_path, params: payload, headers: remote_signature_headers(payload)

        expect(response).to have_http_status(:unauthorized)
      end

      %w[Create Like].each do |activity_type|
        it "returns 503 without recording the activity when object dereference times out for #{activity_type}" do
          signing_actor = FactoryBot.create(:user).fedipub_actor
          path = inbox_path
          object_url = 'https://slow.example/notes/1'
          activity_id = "https://remote.example/activities/#{activity_type.downcase}-timeout-1"
          activity_payload = {
            '@context' => 'https://www.w3.org/ns/activitystreams',
            'id'       => activity_id,
            'type'     => activity_type,
            'actor'    => signing_actor.federated_url,
            'object'   => object_url,
          }.to_json
          allow(Fedipub::Actor).to receive(:find_or_create_by_federation_url).with(signing_actor.federated_url).and_return(signing_actor)
          allow(Fedipub::Utils::JsonRequest).to receive(:get_json).with(object_url).and_raise(Faraday::TimeoutError, 'execution expired')

          post path, params: activity_payload, headers: signature_headers_for(signing_actor, activity_payload)

          expect(response).to have_http_status(:service_unavailable)
          expect(Fedipub::Activity.find_by(federated_url: activity_id)).to be_nil
        end
      end

      it 'uses JsonRequest timeouts for remote JSON-LD @context fetches and falls back on timeout' do
        signing_actor = FactoryBot.create(:user).fedipub_actor
        context_url = 'https://slow.example/context.jsonld'
        activity_payload = {
          '@context' => context_url,
          'id'       => 'https://remote.example/activities/context-timeout-1',
          'type'     => 'Follow',
          'actor'    => signing_actor.federated_url,
          'object'   => actor.federated_url,
        }.to_json
        allow(Fedipub::Actor).to receive(:find_or_create_by_federation_url).with(signing_actor.federated_url).and_return(signing_actor)
        allow(Fedipub::Utils::JsonRequest).to receive(:json_ld_document_loader).with(context_url, anything).and_raise(Faraday::TimeoutError, 'execution expired')
        allow(Fediverse::Inbox).to receive_messages(dispatch_request: true, maybe_forward: nil)

        post inbox_path, params: activity_payload, headers: signature_headers_for(signing_actor, activity_payload)

        expect(response).to have_http_status(:created)
        expect(Fedipub::Utils::JsonRequest).to have_received(:json_ld_document_loader).with(context_url, anything)
      end
    end
  end

  context 'when verify_signatures is true' do
    before { Fedipub::Configuration.verify_signatures = true }

    context 'with an actor inbox' do
      it_behaves_like 'a signed inbox'
    end

    context 'with the shared inbox' do
      let(:inbox_path) { fedipub.server_shared_inbox_path }

      it_behaves_like 'a signed inbox'
    end
  end

  context 'when verify_signatures is false' do
    it 'accepts unsigned POST' do
      allow(Fediverse::Inbox).to receive(:dispatch_request).and_return(true)
      post inbox_path, params: payload, headers: { 'Content-Type' => 'application/activity+json' }
      expect(response).to have_http_status(:created)
    end
  end
end
