# typed: true
# rbs_inline: enabled

require 'fedipub/utils/host'
require 'fedipub/utils/json_request'

module Fediverse
  # Methods related to Webfinger: find accounts, fetch actors,...
  class Webfinger
    # Raised when the remote server answers 410 Gone: the requested resource is reported as gone.
    # A RecordNotFound, so callers that don't care about the difference keep working.
    class GoneError < ActiveRecord::RecordNotFound; end

    class << self
      ACCOUNT_REGEX = /(?<username>[a-z0-9\-_.]+)(?:@(?<domain>.*))?/i

      # Extracts username and domain from an account string.
      # Accepts forms "user@domain", "@user@domain" and "acct:user@domain"
      #
      # @param account [String] Account string
      #
      # @return [MatchData, nil] Matches with +:username+ and +:domain+ or +nil+
      def split_account(account)
        /\A(acct:|@)?#{ACCOUNT_REGEX}\z/io.match account
      end

      # Determines if a given account string should be a local account (same host as configured one)
      #
      # @param hash [Hash, MatchData] Object with +:username+ and +:domain+ keys
      #
      # @return [Boolean]
      def local_user?(hash)
        hash[:username] && (hash[:domain].nil? || (hash[:domain] == Fedipub::Utils::Host.localhost))
      end

      # Fetches a distant actor
      #
      # @param username [String]
      # @param domain [String]
      #
      # @return [Fedipub::Actor]
      # @raise [ActiveRecord::RecordNotFound] when the actor cannot be resolved
      def fetch_actor(username, domain)
        fetch_actor_url webfinger(username, domain)
      end

      # Fetches an actor given its URL
      #
      # @param url [String] Actor's federation URL
      #
      # @return [Fedipub::Actor]
      # @raise [GoneError] when the requested actor resource answers HTTP 410
      # @raise [ActiveRecord::RecordNotFound] when the actor cannot be resolved for another reason
      def fetch_actor_url(url)
        webfinger_to_actor get_json(url)
      end

      # Gets the real actor's federation URL from its username and domain
      #
      # @param username [String]
      # @param domain [String]
      #
      # @return [String] Federation URL
      # @raise [ActiveRecord::RecordNotFound] when the WebFinger response is invalid or has no ActivityPub link
      def webfinger(username, domain)
        links = webfinger_links(webfinger_response(username, domain), "#{username}@#{domain}")
        link = links.find { |l| activitypub_link?(l) }
        href = link['href'] if link
        return href if valid_actor_id?(href)

        raise ActiveRecord::RecordNotFound, "No ActivityPub link in WebFinger payload for #{username}@#{domain}"
      end

      # Returns remote follow link template, or complete link if actor_url is provided
      #
      # @param username [String]
      # @param domain [String]
      # @param actor_url [String] Optional Federation URL to provide when known
      #
      # @return [String, nil] The URL to use as follow URL
      def remote_follow_url(username, domain, actor_url: nil)
        links = webfinger_links(webfinger_response(username, domain), "#{username}@#{domain}")
        link = links.find { |l| l['rel'] == 'http://ostatus.org/schema/1.0/subscribe' }
        template = link['template'] if link
        return nil unless template.is_a?(String) && template.valid_encoding? && template.present?

        if actor_url
          template.gsub('{uri}', CGI.escape(actor_url))
        else
          template
        end
      end

      private

      # Makes a webfinger request for a given username/domain
      # @return [Hash] Webfinger response's content
      def webfinger_response(username, domain)
        scheme = Fedipub.configuration.force_ssl ? 'https' : 'http'
        get_json "#{scheme}://#{domain}/.well-known/webfinger", resource: "acct:#{username}@#{domain}"
      end

      # Extracts the server and port from a string, omitting common ports
      # @return [String] Server and port
      def server_and_port(string)
        uri = URI.parse string
        if uri.port && [80, 443].exclude?(uri.port)
          "#{uri.host}:#{uri.port}"
        else
          uri.host
        end
      end

      # Builds an unsaved remote +Fedipub::Actor+ from an ActivityPub actor document
      # @param data [Hash] ActivityPub actor document
      # @return [Fedipub::Actor]
      # @raise [ActiveRecord::RecordNotFound] when the payload is not a valid actor document
      def webfinger_to_actor(data)
        unless data.is_a?(Hash) && valid_actor_id?(data['id'])
          Fedipub.logger.debug { "Invalid actor payload: #{data.inspect}" }
          raise ActiveRecord::RecordNotFound, "Invalid actor payload (#{data.class})"
        end
        raise ActiveRecord::RecordNotFound, "Invalid UTF-8 in actor payload for #{data['id']}" unless valid_utf8?(data)

        data = data.clone
        id = data.delete('id')
        endpoints = data.delete('endpoints')
        public_key = data.delete('publicKey')
        Fedipub::Actor.new federated_url:    id,
                           username:         data.delete('preferredUsername'),
                           actor_type:       data.delete('type'),
                           name:             data.delete('name'),
                           server:           actor_server(id),
                           inbox_url:        data.delete('inbox'),
                           outbox_url:       data.delete('outbox'),
                           followers_url:    data.delete('followers'),
                           followings_url:   data.delete('following'),
                           profile_url:      data.delete('url'),
                           shared_inbox_url: extract_shared_inbox(endpoints, id),
                           public_key:       extract_public_key(public_key, id),
                           extensions:       data.except('@context'),
                           local:            false
      end

      #: (Object, String) -> Array[Hash[Object, Object]]
      def webfinger_links(json, label)
        unless json.is_a?(Hash)
          Fedipub.logger.debug { "Invalid WebFinger payload for #{label}: #{json.inspect}" }
          raise ActiveRecord::RecordNotFound, "Invalid WebFinger payload for #{label}"
        end

        links = json['links']
        return [] unless links.is_a?(Array)

        links.grep(Hash)
      end

      #: (Hash[Object, Object]) -> bool
      def activitypub_link?(link)
        type = link['type']
        return false unless valid_actor_id?(type)

        Mime::Type.lookup(type)&.to_sym == :activitypub
      end

      #: (Object) -> bool
      def valid_utf8?(value)
        case value
        when String
          valid_utf8_string?(value)
        when Array
          value.all? { |item| valid_utf8?(item) }
        when Hash
          value.all? { |key, val| valid_utf8?(key) && valid_utf8?(val) }
        else
          true
        end
      end

      #: (Object) -> bool
      def valid_utf8_string?(value)
        return false unless value.is_a?(String)
        return value.valid_encoding? if value.encoding == Encoding::UTF_8
        return true if value.ascii_only?

        value.encode(Encoding::UTF_8)
        true
      rescue EncodingError
        false
      end

      #: (Object) -> bool
      def valid_actor_id?(id)
        valid_utf8_string?(id) && id.present?
      end

      #: (String) -> String?
      def actor_server(id)
        server_and_port(id)
      rescue URI::Error => e
        raise ActiveRecord::RecordNotFound, "Invalid actor id #{id.inspect}: #{e.message}"
      end

      #: (Object, String) -> String?
      def extract_shared_inbox(endpoints, id)
        return nil if endpoints.nil?
        raise ActiveRecord::RecordNotFound, "Invalid actor endpoints (#{endpoints.class}) for #{id}" unless endpoints.is_a?(Hash)

        shared_inbox = endpoints['sharedInbox']
        return nil if shared_inbox.nil?
        raise ActiveRecord::RecordNotFound, "Invalid actor sharedInbox (#{shared_inbox.class}) for #{id}" unless shared_inbox.is_a?(String) && shared_inbox.valid_encoding?

        shared_inbox
      end

      #: (Object, String) -> String?
      def extract_public_key(public_key, id)
        case public_key
        when nil
          nil
        when Hash
          extract_public_key_pem(public_key, id)
        when Array
          extract_public_key_from_array(public_key, id)
        else
          raise ActiveRecord::RecordNotFound, "Invalid actor publicKey (#{public_key.class}) for #{id}"
        end
      end

      #: (Array[Object], String) -> String?
      def extract_public_key_from_array(entries, id)
        hashes = entries.map do |item|
          raise ActiveRecord::RecordNotFound, "Invalid actor publicKey array for #{id}" unless item.is_a?(Hash)

          item
        end

        entry = hashes.find { |item| !item['publicKeyPem'].nil? }
        return nil unless entry

        extract_public_key_pem(entry, id)
      end

      #: (Hash[Object, Object], String) -> String?
      def extract_public_key_pem(entry, id)
        pem = entry['publicKeyPem']
        return nil if pem.nil?
        raise ActiveRecord::RecordNotFound, "Invalid actor publicKeyPem (#{pem.class}) for #{id}" unless pem.is_a?(String) && pem.valid_encoding?

        pem
      end

      # Makes a GET request (signed as the application actor) and returns a +Hash+ from the parsed body
      # @return [Hash]
      # @raise [GoneError] when the server answers 410 Gone
      # @raise [ActiveRecord::RecordNotFound] when the response is invalid
      def get_json(url, params = {})
        Fedipub::Utils::JsonRequest.get_json(url, params: params, headers: { accept: 'application/json' })
      rescue Fedipub::Errors::UnhandledResponseStatus => e
        Fedipub.logger.debug { e.message }
        raise GoneError, "#{url} is gone" if e.status == 410

        raise ActiveRecord::RecordNotFound
      rescue Faraday::Error => e
        Fedipub.logger.debug { "Failed to reach server for GET #{url}: #{e.class}" }

        raise ActiveRecord::RecordNotFound
      rescue JSON::ParserError
        Fedipub.logger.debug { "Invalid JSON response for GET #{url}" }

        raise ActiveRecord::RecordNotFound
      rescue URI::InvalidURIError
        Fedipub.logger.debug { "Invalid URI for GET #{url}" }

        raise ActiveRecord::RecordNotFound
      end
    end
  end
end
