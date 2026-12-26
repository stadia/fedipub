# rbs_inline: enabled

require 'fedipub/utils/host'

module Fedipub
  module Rails
    module Server
      module InboxPayload
        extend ActiveSupport::Concern

        private

        def skip_unknown_actor_delete!
          payload = raw_inbox_payload
          return unless unknown_actor_self_delete?(payload)

          Fedipub.logger.debug { "[Inbox] Skipping self-Delete for unknown actor #{extract_activity_id(payload['actor'])}" }
          head :accepted
        end

        def raw_inbox_payload
          content = read_request_body
          return if content.blank?

          parsed = JSON.parse(content)
          parsed if parsed.is_a?(Hash)
        rescue JSON::ParserError
          nil
        end

        def read_request_body
          body = request.body
          return unless body

          body.rewind if body.respond_to?(:rewind)
          body.read
        ensure
          body.rewind if body.respond_to?(:rewind)
        end

        def unknown_actor_self_delete?(payload)
          return false unless payload.is_a?(Hash) && payload['type'] == 'Delete'

          actor_url = extract_activity_id(payload['actor'])
          object_url = extract_activity_id(payload['object'])
          return false unless actor_url && actor_url == object_url

          unknown_distant_actor?(actor_url)
        end

        def extract_activity_id(value)
          id = case value
               when String then value
               when Hash then value['id']
               end
          id if id.is_a?(String) && id.present?
        end

        def unknown_distant_actor?(url)
          uri = URI.parse(url)
          return false unless uri.is_a?(URI::HTTP) && uri.host.present?
          return false if Fedipub::Utils::Host.local_url?(url)

          !Fedipub::Actor.exists?(federated_url: url)
        rescue URI::InvalidURIError
          false
        end

        def payload_from_params
          payload_string = read_request_body
          payload = parse_inbox_json(payload_string.to_s)
          return unless payload.is_a?(Hash)

          hash = compact_payload(payload)
          validate_payload hash
        end

        def parse_inbox_json(payload_string)
          JSON.parse(payload_string)
        rescue JSON::ParserError => e
          Fedipub.logger.warn { "Failed to parse inbox payload: #{e.message}" }
          nil
        end

        def validate_payload(hash)
          return unless hash['@context'] && hash['id'] && hash['type'] && hash['actor'] && hash['object']

          hash
        end

        def compact_payload(payload)
          JSON::LD::API.compact(payload, payload['@context'])
        rescue JSON::LD::JsonLdError => e
          Fedipub.logger.warn { "Unable to compact inbox payload #{payload['id'] || '(no id)'}: #{e.class} #{e.message}" }
          payload
        end

        def supported_inbox_content_type?
          content_type = request.headers['Content-Type'].to_s
          return true if content_type.start_with?('application/activity+json')
          return false unless content_type.start_with?('application/ld+json')

          content_type.include?('https://www.w3.org/ns/activitystreams')
        end
      end
    end
  end
end
